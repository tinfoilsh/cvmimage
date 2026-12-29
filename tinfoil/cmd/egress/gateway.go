package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

const (
	// bindAttempts bounds the ports the relay draws for a stream whose own port is taken.
	bindAttempts = 16
)

// name is the af_unix name of the AF_INET socket at endpoint.
func name(endpoint netip.AddrPort) *unix.SockaddrUnix {
	address := endpoint.Addr().As4()
	return &unix.SockaddrUnix{Name: containernet.NamePrefix + hex.EncodeToString(binary.BigEndian.AppendUint16(address[:], endpoint.Port()))}
}

// port is the port of the AF_INET socket named so. The kernel names a container's sockets, so the port is that socket's own; its address is its namespace's whatever the name says.
func port(named net.Addr) uint16 {
	raw, err := hex.DecodeString(strings.TrimPrefix(named.String(), containernet.NamePrefix))
	if err != nil || len(raw) != containernet.DatagramHeader {
		return 0
	}
	return endpoint(raw).Port()
}

// anywhere is where a socket bound to no address in particular takes what comes for endpoint.
func anywhere(endpoint netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(netip.IPv4Unspecified(), endpoint.Port())
}

// socket returns such a socket for n, which has none until a relay serves it. The caller holds n.mu.
func (n *attachment) socket(sotype int, at netip.AddrPort) (int, error) {
	if n.device == nil {
		return -1, unix.EHOSTUNREACH
	}
	return containernet.BrokerSocket(int(n.device.Fd()), sotype, at)
}

// gatewayIdentity verifies the namespace and both gateway descriptors before publishing them.
func gatewayIdentity(device, streams, datagrams int, address netip.Addr) (uint64, error) {
	own, cookie, err := containernet.Identity(device)
	if err != nil {
		return 0, err
	}
	if own != address || cookie == 0 {
		return 0, errors.New("controller belongs to a different namespace")
	}
	for _, gateway := range []struct{ fd, kind int }{{streams, unix.SOCK_STREAM}, {datagrams, unix.SOCK_DGRAM}} {
		bound, _ := unix.Getsockname(gateway.fd)
		at, named := bound.(*unix.SockaddrUnix)
		kind, _ := unix.GetsockoptInt(gateway.fd, unix.SOL_SOCKET, unix.SO_TYPE)
		here, err := unix.GetsockoptUint64(gateway.fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		if err != nil || here != cookie || !named || at.Name != strings.TrimRight(containernet.GatewayName, "\x00") || kind != gateway.kind {
			return 0, errors.New("descriptor is not a gateway of this controller")
		}
	}
	listening, err := unix.GetsockoptInt(streams, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	if err != nil || listening != 1 {
		return 0, errors.New("stream gateway is not listening")
	}
	return cookie, nil
}

// open connects to destination in n's namespace from source.
func (n *attachment) open(source, destination netip.AddrPort) (net.Conn, error) {
	if n == nil {
		return nil, unix.EHOSTUNREACH
	}
	// A connection from that port which the relay has yet to close still holds it there, and the CVM's services name none.
	fd, err := -1, error(unix.EADDRINUSE)
	for attempt := 0; attempt < bindAttempts && errors.Is(err, unix.EADDRINUSE); attempt++ {
		if attempt > 0 || source.Port() == 0 {
			drawn := containernet.FirstEphemeralPort + rand.IntN(containernet.LastEphemeralPort-containernet.FirstEphemeralPort+1)
			source = netip.AddrPortFrom(source.Addr(), uint16(drawn))
		}
		n.mu.Lock()
		fd, err = n.socket(unix.SOCK_STREAM, source)
		n.mu.Unlock()
	}
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), n.Name)
	defer file.Close()
	err = unix.Connect(fd, name(destination))
	if errors.Is(err, unix.ECONNREFUSED) {
		err = unix.Connect(fd, name(anywhere(destination)))
	}
	// A listener with no room refuses, as it does a container's own socket that does not wait.
	if errors.Is(err, unix.EAGAIN) {
		err = unix.ECONNREFUSED
	}
	if err != nil {
		return nil, err
	}
	return net.FileConn(file)
}

// send passes payload from flow to the socket at destination in flow's namespace, unless that socket is full.
func send(flow *net.UnixConn, payload []byte, destination netip.AddrPort) {
	raw, err := flow.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		if errors.Is(unix.Sendto(int(fd), payload, unix.MSG_DONTWAIT, name(destination)), unix.ECONNREFUSED) {
			unix.Sendto(int(fd), payload, unix.MSG_DONTWAIT, name(anywhere(destination)))
		}
	})
}
