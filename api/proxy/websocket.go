// Copyright IBM Corp. 2020, 2026
// SPDX-License-Identifier: MPL-2.0

package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/boundary/api/consts"
	pb "github.com/hashicorp/boundary/sdk/pbs/proxy"
	"github.com/hashicorp/boundary/sdk/wspb"
)

func (p *ClientProxy) getWsConn(ctx context.Context) (*websocket.Conn, error) {
	conn, resp, err := websocket.Dial(
		ctx,
		fmt.Sprintf("ws://%s/v1/proxy", p.workerAddr),
		&websocket.DialOptions{
			HTTPClient: &http.Client{
				Transport: p.transport,
			},
			Subprotocols: []string{consts.WebsocketProtocolTcpProxyV1},
		},
	)
	if err != nil {
		switch {
		case strings.Contains(err.Error(), "tls: internal error"):
			return nil, errors.New("session credentials were not accepted, or session is unauthorized")
		case strings.Contains(err.Error(), "connect: connection refused"):
			return nil, fmt.Errorf("unable to connect to worker at %s", p.workerAddr)
		default:
			return nil, fmt.Errorf("error dialing the worker: %w", err)
		}
	}

	if resp == nil {
		return nil, errors.New("response from worker is nil")
	}
	if resp.Header == nil {
		return nil, errors.New("response header is nil")
	}
	negProto := resp.Header.Get("Sec-WebSocket-Protocol")
	if negProto != consts.WebsocketProtocolTcpProxyV1 {
		return nil, fmt.Errorf("unexpected negotiated protocol: %s", negProto)
	}
	return conn, nil
}

func (p *ClientProxy) sendSessionTeardown(ctx context.Context) error {
	handshake := pb.ClientHandshake{
		TofuToken: p.tofuToken,
		Command:   pb.HANDSHAKECOMMAND_HANDSHAKECOMMAND_SESSION_CANCEL,
	}
	wsConn, err := p.getWsConn(ctx)
	if err != nil {
		return fmt.Errorf("error fetching connection to send session teardown request to worker: %w", err)
	}
	if err := wspb.Write(ctx, wsConn, &handshake); err != nil {
		return fmt.Errorf("error sending teardown handshake to worker: %w", err)
	}
	wsConn.Close(websocket.StatusNormalClosure, "session teardown finished")

	return nil
}

func (p *ClientProxy) runTcpProxyV1(wsConn *websocket.Conn, listeningConn net.Conn) error {
	handshake := pb.ClientHandshake{TofuToken: p.tofuToken}
	if err := wspb.Write(p.ctx, wsConn, &handshake); err != nil {
		return fmt.Errorf("error sending handshake to worker: %w", err)
	}
	var handshakeResult pb.HandshakeResult
	if err := wspb.Read(p.ctx, wsConn, &handshakeResult); err != nil {
		switch {
		case strings.Contains(err.Error(), "unable to authorize connection"):
			// There's no reason to think we'd be able to authorize any more
			// connections after the first has failed. We don't cancel the
			// context here as existing connections may be fine.
			p.connsLeftCh <- 0
			return errors.New("unable to authorize connection")
		}
		switch {
		case strings.Contains(err.Error(), "tofu token not allowed"):
			// If our tofu token is not allowed something is wrong, and we
			// should cancel anything we have going.
			p.cancel()
			return errors.New("session is already in use")
		default:
			// If we can't handshake we can't do anything, so quit out
			p.cancel()
			return fmt.Errorf("error reading handshake result: %w", err)
		}
	}

	if handshakeResult.GetConnectionsLeft() != -1 {
		p.connsLeftCh <- handshakeResult.GetConnectionsLeft()
	}

	// Get a wrapped net.Conn so we can use io.Copy
	netConn := websocket.NetConn(p.ctx, wsConn, websocket.MessageBinary)

	localWg := new(sync.WaitGroup)
	localWg.Add(2)
	go func() {
		defer localWg.Done()
		io.Copy(netConn, listeningConn)
		netConn.Close()
		listeningConn.Close()
	}()
	go func() {
		defer localWg.Done()
		io.Copy(listeningConn, netConn)
		listeningConn.Close()
		netConn.Close()
	}()
	localWg.Wait()

	return nil
}

// Start the normal websocket to pass through data.
// Idea is:
// udp based tool (e.g. ipmitool) --udp--> boundary connect --tcp--> boundary worker --udp--> real target
func (p *ClientProxy) runUdpProxyV1(wsConn *websocket.Conn, listeningConn *net.UDPConn, opts *Options) (retErr error) {
	/* As UDP is sessionless, we sort of implement the 'sessions' ourselves.
	We create a new websocket connection to the worker for each incoming UDP port on the proxy.
	Any UDP packet coming in on a previously recognised port uses an existing websocket.
	Therefore the worker creates a UDP connection to the target for each local UDP port on the client.
	This way, we know which port to send things back to from target->worker->client. */
	udpAddrToWebSocket := map[string]net.Conn{}

	listenerCloseFunc := func() {
		p.listenerCloseOnce.Do(func() {
			// Forces the for loop to exit instead of spinning on errors
			p.connectionsLeft.Store(0)
			if err := p.listener.Load().(*net.UDPConn).Close(); err != nil && err != net.ErrClosed {
				retErr = errors.Join(retErr, fmt.Errorf("error closing proxy listener: %w", err))
			}
		})
	}

	// Ensure closing the listener runs on any other return condition
	defer listenerCloseFunc()

	activeConnCh := make(chan int32)
	activeConnFn := func(d int32) {
		activeConnCh <- p.activeConns.Add(d)
	}

	var proxyAutoClose *time.Timer
	if opts.withInactivityTimeout > 0 {
		// automatically close the proxy when inactive
		proxyAutoClose = time.AfterFunc(opts.withInactivityTimeout, func() {
			p.cancel()
			p.setCloseReason("Inactivity timeout reached")
		})
		// Stop timer until we have at least one connection, then reset/stop based on activity
		proxyAutoClose.Stop()
	}

	localWg := new(sync.WaitGroup)
	localWg.Add(1)
	go func() {
		defer localWg.Done()
		for {
			var buf []byte = make([]byte, 1024)
			n, from, err := listeningConn.ReadFrom(buf)
			if err != nil {
				fmt.Errorf("error reading udp: %w", err)
				return
			}
			// Get the websocket to worker connection for this particular inbound UDP port
			thisWebConn := udpAddrToWebSocket[from.String()]
			// If we don't yet have a websocket for this inbound UDP port, open a new one
			if thisWebConn == nil {
				wsConn, err := p.getWsConn(p.ctx)
				if err != nil {
					fmt.Errorf("error from getWsConn: %w", err)
					// No reason to think we can successfully handle the next
					// connection that comes our way, so cancel the proxy
					p.cancel()
					return
				}
				handshake := pb.ClientHandshake{TofuToken: p.tofuToken}
				if err := wspb.Write(p.ctx, wsConn, &handshake); err != nil {
					return
				}
				var handshakeResult pb.HandshakeResult
				if err := wspb.Read(p.ctx, wsConn, &handshakeResult); err != nil {
					switch {
					case strings.Contains(err.Error(), "unable to authorize connection"):
						// Ignore here, we might be able to continue if a session times out.
						p.connsLeftCh <- 0
						fmt.Printf("Ignoring inbound connection from %s as we have exceeded the connection limit.\n", from.String())
						continue
					}
					switch {
					case strings.Contains(err.Error(), "tofu token not allowed"):
						// If our tofu token is not allowed something is wrong, and we
						// should cancel anything we have going.
						p.cancel()
						return
					default:
						// If we can't handshake we can't do anything, so quit out
						p.cancel()
						return
					}
				}
				activeConnFn(1)
				

				if handshakeResult.GetConnectionsLeft() != -1 {
					p.connsLeftCh <- handshakeResult.GetConnectionsLeft()
				}
				netConn := websocket.NetConn(p.ctx, wsConn, websocket.MessageBinary)
				localWg.Add(1)
				go func() {
					defer localWg.Done()
					for {
						var buf []byte = make([]byte, 1024)
						n, err := netConn.Read(buf)
						if err != nil {
							fmt.Errorf("error reading udp: %w", err)
							return
						}
						listeningConn.WriteTo(buf[:n], from)
					}
				}()
				udpAddrToWebSocket[from.String()] = netConn
				// Ensure we limit what connections remain open.
				// FIXME replace 10 with an inactivity option that's configurable
				time.AfterFunc(10 * time.Second, func() {
					udpAddrToWebSocket[from.String()].Close()
					delete(udpAddrToWebSocket, from.String())
					if len(udpAddrToWebSocket) == 0 {
						currentConnsLeft := p.connectionsLeft.Load()
						if currentConnsLeft == 0 {
							listenerCloseFunc()
							activeConnCh <- 0
							return
						}
					}
					activeConnFn(-1)
				})

			}
			udpAddrToWebSocket[from.String()].Write(buf[:n])
		}
	}()

	localWg.Add(1)
	go func() {
		defer p.cancel()
		defer func() {
			// Run a function (last, after connwg is done) just to ensure that
			// we drain from this in case any connections starting as this
			// number changes are trying to send the information down
			for {
				select {
				case <-p.connsLeftCh:
				default:
					return
				}
			}
		}()
		defer localWg.Done()
		defer listenerCloseFunc()
		for {
			select {
			case <-p.ctx.Done():
				if err := context.Cause(p.ctx); !errors.Is(err, context.Canceled) {
					p.setCloseReason(err.Error())
				}
				return
			case connsLeft := <-p.connsLeftCh:
				prevConnsLeft := p.connectionsLeft.Load()
				if connsLeft == 0 {
					// TCP would close here, but here we can still be managing the open connections
					// within this runUdpProxy function.
					// Here instead we need to check if we are still waiting for older connections
					if len(udpAddrToWebSocket) == 0 {
						// no active conns and also no remaining conns, quit
						return
					}
				}
				if (prevConnsLeft == connsLeft) {
					// We ignored the incoming packet as we are at max, no change!
					// Therefore don't send any updates to print connections left
					continue
				}
				p.connectionsLeft.Store(connsLeft)
				if p.callerConnsLeftCh != nil {
					p.callerConnsLeftCh <- connsLeft
				}
			case activeConns := <-activeConnCh:
				consLeft := p.connectionsLeft.Load()
				if consLeft == 0 && activeConns == 0 {
					p.setCloseReason("Connection limit reached.")
					return
				}
				switch {
				case proxyAutoClose == nil:
					//  do nothing if timer is not set
				case opts.withInactivityTimeout <= 0:
					// no timeout was set, timer should not be reset for inactivity
					// this should never happen due to the proxyAutoClose nil check above, but just in case
				case activeConns > 0:
					// stop timer when we have a new conneciton
					proxyAutoClose.Stop()
				case activeConns == 0:
					// reset timer when we have no more active connections
					proxyAutoClose.Reset(opts.withInactivityTimeout)
				}
			}
		}
	}()

	localWg.Wait()

	return nil
}
