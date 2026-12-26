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
	// descriptorSize is the size of the one descriptor a helper sends with its answer.
	descriptorSize = 4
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

// socket returns an unbound af_unix socket in n's namespace: the relay's own in the CVM's, and elsewhere one the helper there makes. The caller holds n.mu.
func (n *namespace) socket(sotype int) (int, error) {
	if n.cvm {
		return unix.Socket(unix.AF_UNIX, sotype|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	}
	if n.helper == nil {
		return -1, unix.EHOSTUNREACH
	}
	control := make([]byte, unix.CmsgSpace(descriptorSize))
	var received int
	_, err := n.helper.Write([]byte{byte(sotype)})
	if err == nil {
		_, received, _, _, err = n.helper.ReadMsgUnix(make([]byte, 1), control)
	}
	var descriptors []int
	if messages, _ := unix.ParseSocketControlMessage(control[:received]); err == nil && len(messages) == 1 {
		descriptors, _ = unix.ParseUnixRights(&messages[0])
	}
	// A helper ends with its container. What the relay holds there stays until the container starts again.
	if len(descriptors) != 1 {
		return -1, unix.EHOSTUNREACH
	}
	return descriptors[0], nil
}

// gateway returns a socket in n's namespace bound where the kernel sends what leaves it. The caller holds n.mu.
func (n *namespace) gateway(sotype int) (*os.File, error) {
	asked := sotype
	if !n.cvm {
		asked |= gatewayKept
	}
	fd, err := n.socket(asked)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), n.name)
	err = unix.Bind(fd, &unix.SockaddrUnix{Name: containernet.GatewayName})
	// A helper hands every relay the same gateway, which the relay before this one bound.
	if errors.Is(err, unix.EINVAL) {
		bound, _ := unix.Getsockname(fd)
		if at, named := bound.(*unix.SockaddrUnix); named && at.Name == strings.TrimRight(containernet.GatewayName, "\x00") {
			err = nil
		}
	}
	if err == nil && sotype == unix.SOCK_STREAM {
		err = unix.Listen(fd, unix.SOMAXCONN)
	}
	if err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// open connects to destination in n's namespace from source.
func (n *namespace) open(source, destination netip.AddrPort) (net.Conn, error) {
	n.mu.Lock()
	fd, err := n.socket(unix.SOCK_STREAM)
	n.mu.Unlock()
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), n.name)
	defer file.Close()
	// A connection from that port which the relay has yet to close still holds it there, and the CVM's services name none.
	err = unix.EADDRINUSE
	for attempt := 0; attempt < bindAttempts && errors.Is(err, unix.EADDRINUSE); attempt++ {
		if attempt > 0 || source.Port() == 0 {
			drawn := containernet.FirstEphemeralPort + rand.IntN(containernet.LastEphemeralPort-containernet.FirstEphemeralPort+1)
			source = netip.AddrPortFrom(source.Addr(), uint16(drawn))
		}
		err = unix.Bind(fd, name(source))
	}
	if err == nil {
		err = unix.Connect(fd, name(destination))
	}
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
