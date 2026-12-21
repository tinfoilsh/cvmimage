package main

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"github.com/mdlayher/socket"
	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
)

// clientPrefix is the IPv4 address and port the host puts before each inbound datagram.
const clientPrefix = net.IPv4len + 2

// serveInboundStreams splices each stream the host opens to port to target.
func serveInboundStreams(port uint32, target inboundTarget) error {
	listener, err := vsock.ListenContextID(unix.VMADDR_CID_ANY, port, nil)
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			boot.WidenVsockWindow(conn.(syscall.Conn))
			go func() {
				upstream, err := net.Dial(target.network, target.address)
				if err != nil {
					conn.Close()
					return
				}
				containernet.Splice(conn, upstream)
			}()
		}
	}()
	return nil
}

// serveInboundDatagrams takes the host's channels for an inbound UDP port.
func serveInboundDatagrams(port uint32, target udpTarget) error {
	listener, err := listenDatagrams(port)
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, _, err := listener.Accept(context.Background(), unix.SOCK_CLOEXEC)
			if err != nil {
				return
			}
			go relayInbound(conn, target)
		}
	}()
	return nil
}

type inboundFlow struct {
	socket *net.UDPConn
	idle   *time.Timer
}

// relayInbound gives each client a holder socket bound to the client's address, so the container sees that address.
func relayInbound(conn *socket.Conn, target udpTarget) {
	var mu sync.Mutex
	flows := map[netip.AddrPort]*inboundFlow{}
	defer func() {
		conn.Close()
		mu.Lock()
		for _, flow := range flows {
			flow.socket.Close()
		}
		mu.Unlock()
	}()
	buffer := make([]byte, clientPrefix+maxDatagram)
	for {
		size, err := conn.Read(buffer)
		if err != nil {
			return
		}
		if size < clientPrefix {
			continue
		}
		client := netip.AddrPortFrom(netip.AddrFrom4([4]byte(buffer[:net.IPv4len])), binary.BigEndian.Uint16(buffer[net.IPv4len:clientPrefix]))
		mu.Lock()
		flow := flows[client]
		mu.Unlock()
		if flow == nil {
			if internal(client.Addr()) {
				continue
			}
			socket, err := openFlow(target.holder, client, target.address)
			if err != nil {
				log.Printf("inbound udp from %s: %v", client, err)
				continue
			}
			flow = &inboundFlow{socket: socket, idle: time.AfterFunc(udpFlowIdle, func() { socket.Close() })}
			mu.Lock()
			flows[client] = flow
			mu.Unlock()
			prefix := append([]byte(nil), buffer[:clientPrefix]...)
			go func() {
				forward(flow.socket, conn, prefix, flow.idle)
				flow.idle.Stop()
				flow.socket.Close()
				mu.Lock()
				delete(flows, client)
				mu.Unlock()
			}()
		}
		flow.idle.Reset(udpFlowIdle)
		flow.socket.Write(buffer[clientPrefix:size])
	}
}
