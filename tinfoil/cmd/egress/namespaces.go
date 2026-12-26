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
	"time"

	"github.com/mdlayher/socket"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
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
	name string
	link runtimeconfig.Link
	// cvm marks the CVM's own namespace, which reaches every container.
	cvm     bool
	allowed map[string]runtimeconfig.Allowed
	// sessions are this container's alone, so another container's cannot end them.
	sessions *sessionTable

	mu sync.Mutex
	// helper hands the relay sockets in the namespace of the container that runs now. The CVM's own namespace needs none.
	helper *net.UnixConn
	// streams and datagrams are that namespace's gateways, nil until the relay has bound them.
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
	for key, channel := range t.open {
		channel.end()
		delete(t.open, key)
	}
}

// serve relays what leaves the namespace helper stands in, which comes to the gateways the relay binds there, until the container starts again and brings another.
func (n *namespace) serve(r *relay, helper *net.UnixConn) (err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.release()
	n.helper = helper
	// A hook waits for these gateways: told that there will be none, it fails its container's start at once.
	defer func() {
		if err != nil && helper != nil {
			helper.Write([]byte{gatewaysFailed})
		}
		if err != nil {
			n.release()
		}
	}()
	stream, err := n.gateway(unix.SOCK_STREAM)
	if err != nil {
		return err
	}
	defer stream.Close()
	datagram, err := n.gateway(unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	defer datagram.Close()
	streams, err := net.FileListener(stream)
	if err != nil {
		return err
	}
	datagrams, err := net.FilePacketConn(datagram)
	if err != nil {
		streams.Close()
		return err
	}
	n.streams, n.datagrams, n.flows = streams.(*net.UnixListener), datagrams.(*net.UnixConn), map[netip.AddrPort]*net.UnixConn{}
	if helper != nil {
		if _, err := helper.Write([]byte{gatewaysBound}); err != nil {
			return err
		}
	}
	log.Printf("%s: relaying %s egress", n.name, n.link.Egress)
	go n.serveDatagrams(r, n.datagrams)
	go accept(streams, func(conn net.Conn) { n.stream(r, conn.(*net.UnixConn)) })
	return nil
}

// release gives up the namespace the relay served. The caller holds n.mu.
func (n *namespace) release() {
	if n.helper != nil {
		n.helper.Close()
	}
	if n.streams != nil {
		n.streams.Close()
		n.datagrams.Close()
	}
	for _, flow := range n.flows {
		flow.Close()
	}
	n.sessions.end()
	n.helper, n.streams, n.datagrams, n.flows = nil, nil, nil, nil
}

func endpoint(header []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(header)), binary.BigEndian.Uint16(header[net.IPv4len:]))
}

// stream relays one TCP stream to the address its socket connected to, which the kernel sends ahead of it. The connect succeeds only once that is reached. The gateway says whose the stream is; the kernel says only its port.
func (n *namespace) stream(r *relay, conn *net.UnixConn) {
	from := port(conn.RemoteAddr())
	header := make([]byte, containernet.DatagramHeader)
	if _, err := io.ReadFull(conn, header); err != nil || from == 0 {
		conn.Close()
		return
	}
	destination := endpoint(header)
	if peer := r.peers[destination.Addr()]; peer != nil {
		if !n.cvm && n.link.Networks&peer.link.Networks == 0 {
			refuse(conn, unix.ENETUNREACH)
			return
		}
		upstream, err := peer.open(netip.AddrPortFrom(n.link.Address, from), destination)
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
	switch n.link.Egress {
	case "open":
		if public(destination.Addr()) || netip.MustParsePrefix(containernet.PolicyAliasCIDR).Contains(destination.Addr()) {
			target = destination.String()
		}
	case "allowlist":
		if entry, allowed := n.allowed[allowKey(false, destination)]; allowed {
			target = net.JoinHostPort(entry.Host, strconv.Itoa(entry.Port))
			if entry.Scheme != runtimeconfig.AllowTCP {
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
		log.Printf("%s: %v", n.name, err)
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
		r.intercept(ctx, n.name, conn, upstream, intercepted)
		return
	}
	cancel()
	containernet.Splice(conn, upstream)
}

func refuse(conn net.Conn, reason unix.Errno) {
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
func (n *namespace) serveDatagrams(r *relay, gateway *net.UnixConn) {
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
func (n *namespace) route(r *relay, port uint16, destination netip.AddrPort, payload []byte) {
	// A sender the kernel gave no name is none of the namespace's AF_INET sockets.
	if port == 0 {
		return
	}
	source := netip.AddrPortFrom(n.link.Address, port)
	if peer := r.peers[destination.Addr()]; peer != nil {
		if n.cvm || n.link.Networks&peer.link.Networks != 0 {
			peer.deliver(r, source, destination, payload)
		}
		return
	}
	target, allowed := n.datagramTarget(destination)
	if !allowed {
		return
	}
	key := session{container: source, remote: destination}
	channel, opening := n.sessions.use(key)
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
func (n *namespace) deliver(r *relay, source, destination netip.AddrPort, payload []byte) {
	n.mu.Lock()
	flow := n.flows[source]
	if flow == nil && n.datagrams != nil {
		// A full table gives up one flow, any, so that no sender's many keep the rest out.
		for at, other := range n.flows {
			if len(n.flows) < maxDatagramSessions {
				break
			}
			other.Close()
			delete(n.flows, at)
		}
		if fd, err := n.socket(unix.SOCK_DGRAM); err == nil {
			file := os.NewFile(uintptr(fd), n.name)
			if unix.Bind(fd, name(source)) == nil {
				if conn, err := net.FilePacketConn(file); err == nil {
					flow = conn.(*net.UnixConn)
					n.flows[source] = flow
					go n.serveFlow(r, flow, source)
				}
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
func (n *namespace) serveFlow(r *relay, flow *net.UnixConn, at netip.AddrPort) {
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
		containernet.SendOrDrop(c.conn, payload, nil)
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
		containernet.SendOrDrop(host, payload, nil)
	}
	c.waiting = nil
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

// copyReplies returns a session's datagrams to its container socket, from the remote address, until the session is idle or ended.
func (n *namespace) copyReplies(r *relay, host *socket.Conn, key session) {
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
