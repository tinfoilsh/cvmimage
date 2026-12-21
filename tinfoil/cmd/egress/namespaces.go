package main

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mdlayher/socket"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
)

const (
	registerPrefix   = "register "
	udpFlowIdle      = 2 * time.Minute
	maxDatagram      = 1<<16 - 1
	originalDstSpace = 64
	hostDialTimeout  = 30 * time.Second
)

// namespace is a container namespace with egress, and the relay sockets its holder last handed over.
type namespace struct {
	name    string
	link    runtimeconfig.Link
	allowed map[string]runtimeconfig.Allowed

	mu      sync.Mutex
	sockets []io.Closer
}

// serveRegistrations takes relay sockets from tinfoil-containers.
func (r *relay) serveRegistrations(listener *net.UnixListener) {
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			for {
				message, files, err := containernet.Receive(conn)
				if err != nil {
					return
				}
				name, registering := strings.CutPrefix(message, registerPrefix)
				n := r.policy.namespaces[name]
				if !registering || n == nil || len(files) != 2 {
					log.Printf("refusing registration %q with %d sockets", message, len(files))
					containernet.CloseFiles(files)
					continue
				}
				n.install(r, files[0], files[1])
			}
		}()
	}
}

// install replaces n's relay sockets; closing the old ones ends their loops.
func (n *namespace) install(r *relay, tcp, udp *os.File) {
	listener, err := net.FileListener(tcp)
	packets, packetErr := net.FilePacketConn(udp)
	containernet.CloseFiles([]*os.File{tcp, udp})
	if err != nil || packetErr != nil {
		log.Printf("%s: relay sockets: %v %v", n.name, err, packetErr)
		return
	}
	n.mu.Lock()
	for _, old := range n.sockets {
		old.Close()
	}
	n.sockets = []io.Closer{listener, packets}
	n.mu.Unlock()
	log.Printf("%s: relaying %s egress", n.name, n.link.Egress)
	go n.serveStreams(r, listener)
	go n.serveDatagrams(packets.(*net.UDPConn))
}

func (n *namespace) serveStreams(r *relay, listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go n.stream(r, conn)
	}
}

// stream relays one TCP flow. Its destination is only ever the accepted socket's local address.
func (n *namespace) stream(r *relay, conn net.Conn) {
	destination := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	destination = netip.AddrPortFrom(destination.Addr().Unmap(), destination.Port())
	ctx, cancel := context.WithTimeout(context.Background(), hostDialTimeout)
	defer cancel()
	if internal(destination.Addr()) {
		conn.Close()
		return
	}
	switch n.link.Egress {
	case "open":
		if !public(destination.Addr()) && !netip.MustParsePrefix(containernet.PolicyAliasCIDR).Contains(destination.Addr()) {
			conn.Close()
			return
		}
		upstream, err := dialHost(ctx, destination.String())
		if err != nil {
			log.Printf("%s: %v", n.name, err)
			conn.Close()
			return
		}
		cancel()
		containernet.Splice(conn, upstream)
	case "allowlist":
		entry, allowed := n.allowed[allowKey(false, destination)]
		if !allowed {
			conn.Close()
			return
		}
		target := net.JoinHostPort(entry.Host, strconv.Itoa(entry.Port))
		if entry.Scheme == runtimeconfig.AllowTCP {
			upstream, err := dialHost(ctx, target)
			if err != nil {
				log.Printf("%s: %v", n.name, err)
				conn.Close()
				return
			}
			cancel()
			containernet.Splice(conn, upstream)
			return
		}
		r.intercept(ctx, n.name, conn, entry.Host, target)
	default:
		conn.Close()
	}
}

// intercept verifies the host upstream before answering the container, so the host's ALPN choice is the only one offered.
func (r *relay) intercept(ctx context.Context, name string, conn net.Conn, host, target string) {
	var upstream *tls.Conn
	server := tls.Server(conn, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			raw, err := dialHost(ctx, target)
			if err != nil {
				return nil, err
			}
			upstream = tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: hello.SupportedProtos})
			if err := upstream.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			leaf, err := r.authority.leaf(host)
			if err != nil {
				return nil, err
			}
			config := &tls.Config{Certificates: []tls.Certificate{*leaf}}
			if protocol := upstream.ConnectionState().NegotiatedProtocol; protocol != "" {
				config.NextProtos = []string{protocol}
			}
			return config, nil
		},
	})
	if err := server.HandshakeContext(ctx); err != nil {
		log.Printf("%s: %s: %v", name, target, err)
		conn.Close()
		if upstream != nil {
			upstream.Close()
		}
		return
	}
	containernet.Splice(server, upstream)
}

// serveDatagrams takes each flow's first datagram; the flow's connected holder socket takes the rest.
func (n *namespace) serveDatagrams(packets *net.UDPConn) {
	var flows flowTable
	buffer, oob := make([]byte, maxDatagram), make([]byte, originalDstSpace)
	for {
		size, oobSize, _, source, err := packets.ReadMsgUDPAddrPort(buffer, oob)
		if err != nil {
			return
		}
		destination, ok := originalDestination(oob[:oobSize])
		if !ok {
			continue
		}
		key := unmapped(source).String() + ">" + destination.String()
		if host := flows.get(key); host != nil {
			sendOrDrop(host, buffer[:size])
			continue
		}
		target, allowed := n.datagramTarget(destination)
		if !allowed {
			continue
		}
		flow, err := openFlow(containernet.HolderDir(n.name), destination, unmapped(source))
		if err != nil {
			log.Printf("%s: udp flow to %s: %v", n.name, destination, err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), hostDialTimeout)
		host, err := dialDatagrams(ctx, target)
		cancel()
		if err != nil {
			flow.Close()
			continue
		}
		sendOrDrop(host, buffer[:size])
		flows.run(key, host, func() { pump(flow, host) })
	}
}

// flowTable finds the host channel of a flow whose holder socket does not exist yet when a datagram arrives.
type flowTable struct {
	mu    sync.Mutex
	flows map[string]*socket.Conn
}

func (t *flowTable) get(key string) *socket.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.flows[key]
}

func (t *flowTable) run(key string, host *socket.Conn, carry func()) {
	t.mu.Lock()
	if t.flows == nil {
		t.flows = map[string]*socket.Conn{}
	}
	t.flows[key] = host
	t.mu.Unlock()
	go func() {
		carry()
		t.mu.Lock()
		delete(t.flows, key)
		t.mu.Unlock()
	}()
}

// openFlow asks the holder in dir for a UDP socket bound to local and connected to remote.
func openFlow(dir string, local, remote netip.AddrPort) (*net.UDPConn, error) {
	files, err := containernet.Ask(dir, containernet.RequestUDP+" "+local.String()+" "+remote.String())
	if err != nil {
		return nil, err
	}
	defer containernet.CloseFiles(files)
	packets, err := net.FilePacketConn(files[0])
	if err != nil {
		return nil, err
	}
	return packets.(*net.UDPConn), nil
}

func (n *namespace) datagramTarget(destination netip.AddrPort) (string, bool) {
	if internal(destination.Addr()) {
		return "", false
	}
	switch n.link.Egress {
	case "open":
		return destination.String(), public(destination.Addr())
	case "allowlist":
		entry, allowed := n.allowed[allowKey(true, destination)]
		return net.JoinHostPort(entry.Host, strconv.Itoa(entry.Port)), allowed
	}
	return "", false
}

// pump carries a flow's datagrams both ways until it is idle for udpFlowIdle.
func pump(flow *net.UDPConn, host *socket.Conn) {
	closeBoth := func() { flow.Close(); host.Close() }
	idle := time.AfterFunc(udpFlowIdle, closeBoth)
	defer idle.Stop()
	go func() {
		buffer := make([]byte, maxDatagram)
		for {
			size, err := host.Read(buffer)
			if err != nil {
				closeBoth()
				return
			}
			idle.Reset(udpFlowIdle)
			flow.Write(buffer[:size])
		}
	}()
	forward(flow, host, nil, idle)
	closeBoth()
}

// forward sends each datagram flow receives to host, after prefix, until flow closes.
func forward(flow *net.UDPConn, host *socket.Conn, prefix []byte, idle *time.Timer) {
	buffer := make([]byte, len(prefix)+maxDatagram)
	copy(buffer, prefix)
	for {
		size, err := flow.Read(buffer[len(prefix):])
		if err != nil {
			return
		}
		idle.Reset(udpFlowIdle)
		sendOrDrop(host, buffer[:len(prefix)+size])
	}
}

func originalDestination(oob []byte) (netip.AddrPort, bool) {
	controls, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, control := range controls {
		if control.Header.Level != unix.SOL_IP || control.Header.Type != unix.IP_ORIGDSTADDR {
			continue
		}
		address, err := unix.ParseOrigDstAddr(&control)
		if inet, ok := address.(*unix.SockaddrInet4); err == nil && ok {
			return netip.AddrPortFrom(netip.AddrFrom4(inet.Addr), uint16(inet.Port)), true
		}
	}
	return netip.AddrPort{}, false
}

func unmapped(address netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
}
