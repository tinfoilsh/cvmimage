package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mdlayher/socket"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

const (
	datagramIdle    = 2 * time.Minute
	hostDialTimeout = 30 * time.Second
	// maxDatagramSessions bounds the host channels one container holds open for datagrams.
	maxDatagramSessions = 256
	// maxWaitingDatagrams and maxWaitingBytes bound what one session keeps while its host channel opens, as Linux's default unres_qlen_bytes bounds what it keeps for a next hop it is still resolving: 256 packets of medium size.
	maxWaitingDatagrams = 256
	maxWaitingBytes     = 212992
)

type namespace struct {
	containernet.Peer
	// cvm marks the CVM's own namespace, which reaches every container.
	cvm      bool
	attachMu sync.Mutex // serializes discovery through acknowledgment for this address
	current  atomic.Pointer[attachment]
}

// Each attachment owns one transport namespace. A worker can only reply through the attachment that started it.
type attachment struct {
	containernet.Peer
	cvm      bool
	cookie   uint64
	sessions sessionTable
	mu       sync.Mutex
	// device makes the relay sockets where the AF_INET sockets of the container that runs now have theirs.
	device *os.File
	// streams and datagrams are the gateways bound there, nil until the relay serves them.
	streams   *net.UnixListener
	datagrams *net.UnixConn
	// flows are the datagram sockets the relay holds in the namespace, each at the address it speaks for.
	flows map[netip.AddrPort]*net.UnixConn
}

// session names one container UDP socket's exchange with one destination.
type session struct {
	container netip.AddrPort
	remote    netip.AddrPort
}

// hostChannel is a session's way to the host. Until conn is open, datagrams for it wait in order.
type hostChannel struct {
	mu      sync.Mutex
	conn    *socket.Conn
	waiting [][]byte
	held    int
	used    time.Time
	end     context.CancelFunc
}

// sessionTable holds a container's sessions. A full one ends the session whose container has been silent longest: a container's closed socket leaves nothing else to tell its sessions by.
type sessionTable struct {
	mu   sync.Mutex
	open map[session]*hostChannel
}

func (t *sessionTable) use(key session) (channel *hostChannel, ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open == nil {
		return nil, nil
	}
	if channel = t.open[key]; channel == nil {
		if len(t.open) >= maxDatagramSessions {
			var silent session
			for candidate, other := range t.open {
				if t.open[silent] == nil || other.used.Before(t.open[silent].used) {
					silent = candidate
				}
			}
			t.open[silent].end()
			delete(t.open, silent)
		}
		channel = &hostChannel{}
		ctx, channel.end = context.WithCancel(context.Background())
		t.open[key] = channel
	}
	channel.used = time.Now()
	return channel, ctx
}

func (t *sessionTable) remove(key session, channel *hostChannel) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open[key] == channel {
		delete(t.open, key)
	}
}

// end closes every session: the sockets they answered were the container's that is gone.
func (t *sessionTable) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, channel := range t.open {
		channel.end()
	}
	t.open = nil
}

// serve relays what leaves a namespace, which comes to the gateways stream and datagram, until the container starts again and brings others. The three descriptors become the relay's.
func (n *namespace) serve(r *relay, device, stream, datagram int) error {
	controller := os.NewFile(uintptr(device), n.Name)
	streamFile := os.NewFile(uintptr(stream), n.Name)
	datagramFile := os.NewFile(uintptr(datagram), n.Name)
	defer streamFile.Close()
	defer datagramFile.Close()

	cookie, err := gatewayIdentity(device, stream, datagram, n.Address)
	if err != nil {
		controller.Close()
		return err
	}
	if current := n.current.Load(); current != nil && current.cookie == cookie {
		controller.Close()
		return nil
	}
	streams, err := net.FileListener(streamFile)
	if err != nil {
		controller.Close()
		return err
	}
	datagrams, err := net.FilePacketConn(datagramFile)
	if err != nil {
		streams.Close()
		controller.Close()
		return err
	}
	a := &attachment{
		Peer: n.Peer, cvm: n.cvm, cookie: cookie, device: controller,
		streams:   streams.(*net.UnixListener),
		datagrams: datagrams.(*net.UnixConn),
		flows:     make(map[netip.AddrPort]*net.UnixConn),
		sessions:  sessionTable{open: make(map[session]*hostChannel)},
	}
	if old := n.current.Swap(a); old != nil {
		old.close()
	}
	log.Printf("%s: relaying %s egress", n.Name, n.Egress)
	go a.serveDatagrams(r, a.datagrams)
	go containernet.Accept(a.streams, func(conn net.Conn) { a.stream(r, conn.(*net.UnixConn)) })
	return nil
}

func (n *attachment) close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.device.Close()
	n.device = nil
	n.streams.Close()
	n.datagrams.Close()
	for _, flow := range n.flows {
		flow.Close()
	}
	n.flows = nil
	n.sessions.end()
}

func endpoint(header []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(header)), binary.BigEndian.Uint16(header[net.IPv4len:]))
}

// stream relays one TCP stream to the address its socket connected to, which the kernel sends ahead of it. The connect succeeds only once that is reached. The gateway says whose the stream is; the kernel says only its port.
func (n *attachment) stream(r *relay, conn *net.UnixConn) {
	from := port(conn.RemoteAddr())
	header := make([]byte, containernet.DatagramHeader)
	if _, err := io.ReadFull(conn, header); err != nil || from == 0 {
		conn.Close()
		return
	}
	destination := endpoint(header)
	if peer := r.peers[destination.Addr()]; peer != nil {
		if !n.cvm && n.Networks&peer.Networks == 0 {
			refuse(conn, unix.ENETUNREACH)
			return
		}
		upstream, err := peer.current.Load().open(netip.AddrPortFrom(n.Address, from), destination)
		if err != nil {
			reason := unix.ECONNREFUSED
			errors.As(err, &reason)
			refuse(conn, reason)
			return
		}
		conn.Write([]byte{containernet.StreamConnected})
		containernet.Splice(conn, upstream)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), hostDialTimeout)
	defer cancel()
	var target, intercepted string
	switch n.Egress {
	case "open":
		if public(destination.Addr()) || netip.MustParsePrefix(containernet.PolicyAliasCIDR).Contains(destination.Addr()) {
			target = destination.String()
		}
	case "allowlist":
		if entry, allowed := n.TCP[destination]; allowed {
			target = net.JoinHostPort(entry.Host, strconv.Itoa(int(destination.Port())))
			if entry.TLS {
				intercepted = entry.Host
			}
		}
	}
	if target == "" || internal(destination.Addr()) {
		refuse(conn, unix.ENETUNREACH)
		return
	}
	upstream, err := dialHost(ctx, target)
	if err != nil {
		log.Printf("%s: %v", n.Name, err)
		// The host's status ends as Go's dial error does when the host's own dial timed out.
		if ctx.Err() != nil || strings.HasSuffix(err.Error(), os.ErrDeadlineExceeded.Error()) {
			refuse(conn, unix.ETIMEDOUT)
		} else {
			refuse(conn, unix.ECONNREFUSED)
		}
		return
	}
	conn.Write([]byte{containernet.StreamConnected})
	if intercepted != "" {
		r.intercept(ctx, n.Name, conn, upstream, intercepted)
		return
	}
	cancel()
	containernet.Splice(conn, upstream)
}

// refuse answers a container's connect with why it failed: one of the reasons the kernel passes on, and a refusal for any other, so that no error of the relay's own reaches a container.
func refuse(conn net.Conn, reason unix.Errno) {
	switch reason {
	case unix.ENETUNREACH, unix.EHOSTUNREACH, unix.ETIMEDOUT:
	default:
		reason = unix.ECONNREFUSED
	}
	conn.Write([]byte{byte(reason)})
	conn.Close()
}

// intercept verifies the host upstream before answering the container, so the host's ALPN choice is the only one offered.
func (r *relay) intercept(ctx context.Context, name string, conn, raw net.Conn, host string) {
	var upstream *tls.Conn
	server := tls.Server(conn, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			upstream = tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, NextProtos: hello.SupportedProtos})
			if err := upstream.HandshakeContext(ctx); err != nil {
				return nil, fmt.Errorf("TLS 1.3 handshake with the host: %w", err)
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
		log.Printf("%s: %s: %v", name, host, err)
		conn.Close()
		raw.Close()
		return
	}
	containernet.Splice(server, upstream)
}

// serveDatagrams takes the first datagram a UDP socket sends to an address, which comes to the gateway behind that address; the rest come to the socket the relay then holds there.
func (n *attachment) serveDatagrams(r *relay, gateway *net.UnixConn) {
	message := make([]byte, containernet.DatagramHeader+containernet.MaxDatagram)
	for {
		size, from, err := gateway.ReadFromUnix(message)
		if err != nil {
			return
		}
		if size >= containernet.DatagramHeader {
			n.route(r, port(from), endpoint(message), message[containernet.DatagramHeader:size])
		}
	}
}

// route relays what the socket at port of n's address sent to destination: to a container that shares a network, or to the host over a channel of its own.
func (n *attachment) route(r *relay, port uint16, destination netip.AddrPort, payload []byte) {
	// A sender the kernel gave no name is none of the namespace's AF_INET sockets.
	if port == 0 {
		return
	}
	source := netip.AddrPortFrom(n.Address, port)
	if peer := r.peers[destination.Addr()]; peer != nil {
		if n.cvm || n.Networks&peer.Networks != 0 {
			peer.current.Load().deliver(r, source, destination, payload)
		}
		return
	}
	target, allowed := n.datagramTarget(destination)
	if !allowed {
		return
	}
	key := session{container: source, remote: destination}
	channel, opening := n.sessions.use(key)
	if channel == nil {
		return
	}
	channel.send(payload)
	if opening == nil {
		return
	}
	// The host is asked for the channel aside, so no other socket's datagrams wait for it.
	go func() {
		defer n.sessions.remove(key, channel)
		defer channel.end()
		dialing, cancel := context.WithTimeout(opening, hostDialTimeout)
		host, err := dialDatagrams(dialing, target)
		cancel()
		if err != nil {
			return
		}
		defer context.AfterFunc(opening, func() { host.Close() })()
		channel.open(host)
		n.copyReplies(r, host, key)
	}()
}

// deliver sends payload to destination in n's namespace from source, where the relay holds a socket for as long as it is used.
func (n *attachment) deliver(r *relay, source, destination netip.AddrPort, payload []byte) {
	if n == nil {
		return
	}
	n.mu.Lock()
	flow := n.flows[source]
	if flow == nil && n.device != nil {
		// A full table gives up one flow, any, so that no sender's many keep the rest out.
		for at, other := range n.flows {
			if len(n.flows) < maxDatagramSessions {
				break
			}
			other.Close()
			delete(n.flows, at)
		}
		if fd, err := n.socket(unix.SOCK_DGRAM, source); err == nil {
			file := os.NewFile(uintptr(fd), n.Name)
			if conn, err := net.FilePacketConn(file); err == nil {
				flow = conn.(*net.UnixConn)
				n.flows[source] = flow
				go n.serveFlow(r, flow, source)
			}
			file.Close()
		}
	}
	n.mu.Unlock()
	if flow != nil {
		flow.SetReadDeadline(time.Now().Add(datagramIdle))
		send(flow, payload, destination)
	}
}

// serveFlow relays what n's sockets send to the address a flow is at, until none has for a while.
func (n *attachment) serveFlow(r *relay, flow *net.UnixConn, at netip.AddrPort) {
	message := make([]byte, containernet.MaxDatagram)
	for {
		size, from, err := flow.ReadFromUnix(message)
		if err != nil {
			break
		}
		n.route(r, port(from), at, message[:size])
	}
	n.mu.Lock()
	if n.flows[at] == flow {
		delete(n.flows, at)
	}
	n.mu.Unlock()
	flow.Close()
}

// send passes a datagram to the host, or keeps it for the channel that is still opening.
func (c *hostChannel) send(payload []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.conn != nil:
		c.conn.SetReadDeadline(time.Now().Add(datagramIdle))
		sendDatagram(c.conn, payload)
	case len(c.waiting) < maxWaitingDatagrams && c.held+len(payload) <= maxWaitingBytes:
		c.waiting = append(c.waiting, bytes.Clone(payload))
		c.held += len(payload)
	}
}

// open sends the host what waited for its channel.
func (c *hostChannel) open(host *socket.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn = host
	for _, payload := range c.waiting {
		sendDatagram(host, payload)
	}
	c.waiting = nil
}

func (n *attachment) datagramTarget(destination netip.AddrPort) (string, bool) {
	if internal(destination.Addr()) {
		return "", false
	}
	switch n.Egress {
	case "open":
		return destination.String(), public(destination.Addr())
	case "allowlist":
		host, allowed := n.UDP[destination]
		return net.JoinHostPort(host, strconv.Itoa(int(destination.Port()))), allowed
	}
	return "", false
}

// copyReplies returns a session's datagrams to its container socket, from the remote address, until the session is idle or ended.
func (n *attachment) copyReplies(r *relay, host *socket.Conn, key session) {
	message := make([]byte, containernet.MaxDatagram)
	for {
		host.SetReadDeadline(time.Now().Add(datagramIdle))
		size, err := host.Read(message)
		if err != nil {
			break
		}
		n.deliver(r, key.remote, key.container, message[:size])
	}
	host.Close()
}
