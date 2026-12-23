package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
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
	name    string
	link    runtimeconfig.Link
	allowed map[string]runtimeconfig.Allowed
	// sessions are this container's alone, so another container's cannot end them.
	sessions *sessionTable
}

// session names one container UDP socket's exchange with one destination.
type session struct {
	container netip.AddrPort
	remote    [containernet.DatagramHeader]byte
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

// transparent makes a socket the relay's: the kernel sends it what containers address outside the CVM, and takes its word for where a datagram is from.
func transparent(_, _ string, conn syscall.RawConn) error {
	var err error
	if controlErr := conn.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
	}); controlErr != nil {
		return controlErr
	}
	return err
}

// serve relays what n's container sends outside the CVM, at the container's address, where the kernel sends it. A socket of its own keeps another container's datagrams from crowding its queue.
func (n *namespace) serve(ctx context.Context, r *relay) error {
	config := net.ListenConfig{Control: transparent}
	address := net.JoinHostPort(n.link.Address.String(), "0")
	streams, err := config.Listen(ctx, "tcp4", address)
	if err != nil {
		return err
	}
	datagrams, err := config.ListenPacket(ctx, "udp4", address)
	if err != nil {
		return err
	}
	log.Printf("%s: relaying %s egress", n.name, n.link.Egress)
	go accept(streams, func(conn net.Conn) {
		if addrPort(conn.RemoteAddr()).Addr() == n.link.Address {
			n.stream(r, conn.(*net.TCPConn))
		} else {
			refuse(conn, unix.ENETUNREACH)
		}
	})
	go n.serveDatagrams(datagrams.(*net.UDPConn))
	return nil
}

func addrPort(address net.Addr) netip.AddrPort {
	full := address.(*net.TCPAddr).AddrPort()
	return netip.AddrPortFrom(full.Addr().Unmap(), full.Port())
}

// stream relays one TCP stream to the address its container connected to, which the kernel gives as the stream's own. The container's connect succeeds only once that is reached.
func (n *namespace) stream(r *relay, conn *net.TCPConn) {
	destination := addrPort(conn.LocalAddr())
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

// serveDatagrams relays the container's UDP sockets. Each datagram comes behind the address it is for, and each destination a socket may reach gets a host channel of its own.
func (n *namespace) serveDatagrams(containers *net.UDPConn) {
	message := make([]byte, containernet.DatagramHeader+containernet.MaxDatagram)
	for {
		size, from, err := containers.ReadFromUDPAddrPort(message)
		if err != nil {
			log.Printf("%s: datagrams: %v", n.name, err)
			return
		}
		if from.Addr().Unmap() != n.link.Address || size < containernet.DatagramHeader {
			continue
		}
		key := session{container: from, remote: [containernet.DatagramHeader]byte(message)}
		destination := netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(key.remote[:])), binary.BigEndian.Uint16(key.remote[net.IPv4len:]))
		target, allowed := n.datagramTarget(destination)
		if !allowed {
			continue
		}
		channel, opening := n.sessions.use(key)
		channel.send(message[containernet.DatagramHeader:size])
		if opening == nil {
			continue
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
			copyReplies(containers, host, key)
		}()
	}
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

// copyReplies returns a session's datagrams to its container socket, each behind the remote address, until the session is idle or ended.
func copyReplies(containers *net.UDPConn, host *socket.Conn, key session) {
	message := append(key.remote[:], make([]byte, containernet.MaxDatagram)...)
	for {
		host.SetReadDeadline(time.Now().Add(datagramIdle))
		size, err := host.Read(message[len(key.remote):])
		if err != nil {
			break
		}
		containers.WriteToUDPAddrPort(message[:len(key.remote)+size], key.container)
	}
	host.Close()
}
