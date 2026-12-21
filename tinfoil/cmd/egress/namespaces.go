package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
	// maxDatagramSessions bounds the host channels one network's containers hold open for datagrams.
	maxDatagramSessions = 256
)

type namespace struct {
	name    string
	link    runtimeconfig.Link
	allowed map[string]runtimeconfig.Allowed
	// sessions is shared by the containers of the network.
	sessions chan struct{}
}

// serve listens in the directory n's holder mounts, replacing only the sockets a previous relay left in it.
func (n *namespace) serve(r *relay) error {
	dir := containernet.EgressDir(n.name)
	if err := os.MkdirAll(dir, egressDirMode); err != nil {
		return err
	}
	streams, err := listenUnix("unix", filepath.Join(dir, containernet.StreamSocket))
	if err != nil {
		return err
	}
	datagrams, err := listenUnix("unixpacket", filepath.Join(dir, containernet.DatagramSocket))
	if err != nil {
		return err
	}
	log.Printf("%s: relaying %s egress", n.name, n.link.Egress)
	go accept(streams, func(conn net.Conn) { n.stream(r, conn.(*net.UnixConn)) })
	go accept(datagrams, func(conn net.Conn) { n.datagrams(conn.(*net.UnixConn)) })
	return nil
}

// stream relays one TCP stream. Its destination is only ever the one its request line names, and the container's socket is connected only once that is reached.
func (n *namespace) stream(r *relay, conn *net.UnixConn) {
	conn.SetReadDeadline(time.Now().Add(connectHeaderTimeout))
	line, err := readLine(conn)
	address, requested := strings.CutPrefix(line, containernet.StreamRequest+" ")
	destination, parseErr := netip.ParseAddrPort(address)
	if err != nil || !requested || parseErr != nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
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
		if ctx.Err() != nil {
			refuse(conn, unix.ETIMEDOUT)
		} else {
			refuse(conn, unix.ECONNREFUSED)
		}
		return
	}
	conn.Write([]byte{containernet.StreamConnected})
	conn.SetReadDeadline(time.Now().Add(connectHeaderTimeout))
	fd, err := containernet.ReceiveDescriptor(conn)
	if err != nil {
		upstream.Close()
		return
	}
	file := os.NewFile(uintptr(fd), containernet.StreamSocket)
	stream, err := net.FileConn(file)
	file.Close()
	if err != nil {
		upstream.Close()
		return
	}
	if intercepted != "" {
		r.intercept(ctx, n.name, stream, upstream, intercepted)
		return
	}
	cancel()
	containernet.Splice(stream, upstream)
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
		log.Printf("%s: %s: %v", name, host, err)
		conn.Close()
		raw.Close()
		return
	}
	containernet.Splice(server, upstream)
}

// datagrams relays one container UDP socket. Each destination it may reach gets a host channel of its own.
func (n *namespace) datagrams(container *net.UnixConn) {
	var sessions sync.Map
	message := make([]byte, containernet.DatagramHeader+containernet.MaxDatagram)
	for {
		size, err := container.Read(message)
		if err != nil || size < containernet.DatagramHeader {
			break
		}
		remote, payload := [containernet.DatagramHeader]byte(message), message[containernet.DatagramHeader:size]
		if known, ok := sessions.Load(remote); ok {
			host := known.(*socket.Conn)
			host.SetReadDeadline(time.Now().Add(datagramIdle))
			containernet.SendOrDrop(host, payload, nil)
			continue
		}
		destination := netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(remote[:])), binary.BigEndian.Uint16(remote[net.IPv4len:]))
		target, allowed := n.datagramTarget(destination)
		if !allowed {
			continue
		}
		select {
		case n.sessions <- struct{}{}:
		default:
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), hostDialTimeout)
		host, err := dialDatagrams(ctx, target)
		cancel()
		if err != nil {
			<-n.sessions
			continue
		}
		containernet.SendOrDrop(host, payload, nil)
		sessions.Store(remote, host)
		go func() {
			copyReplies(container, host, remote)
			sessions.Delete(remote)
			<-n.sessions
		}()
	}
	container.Close()
	sessions.Range(func(_, host any) bool {
		host.(*socket.Conn).Close()
		return true
	})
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

// copyReplies returns a session's datagrams to the container, each behind remote's address, until the session is idle.
func copyReplies(container *net.UnixConn, host *socket.Conn, remote [containernet.DatagramHeader]byte) {
	message := append(remote[:], make([]byte, containernet.MaxDatagram)...)
	for {
		host.SetReadDeadline(time.Now().Add(datagramIdle))
		size, err := host.Read(message[len(remote):])
		if err != nil {
			break
		}
		containernet.SendOrDrop(container, message[:len(remote)+size], nil)
	}
	host.Close()
}
