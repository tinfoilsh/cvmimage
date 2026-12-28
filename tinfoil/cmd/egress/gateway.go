package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

const (
	// bindAttempts bounds the ports the relay draws for a stream whose own port is taken.
	bindAttempts = 16
)

// probeAddress is an outside address that no traffic has, where the relay binds a socket for a moment to learn of a device, at a port drawn each time so that two attaches to one device do not meet there.
var probeAddress = netip.MustParseAddr("240.0.0.1")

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

// mint returns an af_unix socket of sotype, which does not block, where the AF_INET sockets of the namespace device was opened in have theirs. The kernel binds it: at the gateway's name for no at, else at the name of the AF_INET socket at at, which it refuses for an address a socket of that namespace could itself have.
func mint(device, sotype int, at netip.AddrPort) (int, error) {
	// request is struct ib_bind of kernel/inet-broker/inet_broker.h.
	request := struct {
		sotype  uint32
		address [net.IPv4len]byte
		port    [2]byte
		_       uint16
	}{sotype: uint32(sotype)}
	if at.IsValid() {
		request.address = at.Addr().As4()
		binary.BigEndian.PutUint16(request.port[:], at.Port())
	}
	fd, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(device), containernet.SocketRequest, uintptr(unsafe.Pointer(&request)))
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// socket returns such a socket for n, which has none until a relay serves it. The caller holds n.mu.
func (n *namespace) socket(sotype int, at netip.AddrPort) (int, error) {
	if n.device == nil {
		return -1, unix.EHOSTUNREACH
	}
	return mint(int(n.device.Fd()), sotype, at)
}

// gateway returns a socket bound where the kernel sends what leaves that namespace.
func gateway(device, sotype int) (int, error) {
	fd, err := mint(device, sotype, netip.AddrPort{})
	if err == nil && sotype == unix.SOCK_STREAM {
		if err = unix.Listen(fd, unix.SOMAXCONN); err != nil {
			unix.Close(fd)
		}
	}
	if err != nil {
		return -1, err
	}
	return fd, nil
}

// mismatch says what is wrong, if anything, with what a helper sent for the container at address. The device binds a socket at any address but its namespace's own, and at none before the namespace has one: so it is that container's. Each gateway is at the gateway's name in the namespace the device makes sockets in.
func mismatch(device, streams, datagrams int, address netip.Addr) error {
	port := uint16(1 + rand.IntN(math.MaxUint16))
	probe, err := mint(device, unix.SOCK_DGRAM, netip.AddrPortFrom(probeAddress, port))
	if err != nil {
		return fmt.Errorf("its helper sent a device that makes it no socket: %v", err)
	}
	defer unix.Close(probe)
	if own, err := mint(device, unix.SOCK_DGRAM, netip.AddrPortFrom(address, port)); !errors.Is(err, unix.EADDRNOTAVAIL) {
		if err == nil {
			unix.Close(own)
		}
		return errors.New("its helper sent the device of another namespace")
	}
	where, err := unix.GetsockoptUint64(probe, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
	if err != nil {
		return err
	}
	for fd, sotype := range map[int]int{streams: unix.SOCK_STREAM, datagrams: unix.SOCK_DGRAM} {
		bound, _ := unix.Getsockname(fd)
		at, named := bound.(*unix.SockaddrUnix)
		kind, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		here, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
		if err != nil || here != where || !named || at.Name != strings.TrimRight(containernet.GatewayName, "\x00") || kind != sotype {
			return errors.New("its helper sent a socket that is not its gateway")
		}
	}
	return nil
}

// open connects to destination in n's namespace from source.
func (n *namespace) open(source, destination netip.AddrPort) (net.Conn, error) {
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
	file := os.NewFile(uintptr(fd), n.name)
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
