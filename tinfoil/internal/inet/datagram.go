package inet

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	inetshim "github.com/tinfoilsh/inet-shim"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// carrier takes the datagrams of a UDP socket to and from the CVM's other UDP sockets, and the egress relay. Each travels behind an address: its source between sockets, the one it is to or from at the relay.
type carrier struct {
	s    *sockets
	port uint16
	// inside is bound to the file that stands for the port, and outside connected to the relay: the container may lack either.
	inside, outside *net.UnixConn
	messages        chan []byte
	closed          chan struct{}
	once            sync.Once
}

func (s *sockets) Datagrams(local netip.AddrPort) (inetshim.Conn, error) {
	c := &carrier{s: s, port: local.Port(), messages: make(chan []byte), closed: make(chan struct{})}
	if s.Dir != "" {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), "")
		defer file.Close()
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED, 1)
		if err := s.bindFile(fd, local.Addr(), containernet.DatagramName+strconv.Itoa(int(local.Port()))); err != nil {
			return nil, err
		}
		conn, err := net.FileConn(file)
		if err != nil {
			return nil, err
		}
		c.inside = conn.(*net.UnixConn)
		go c.receive(c.inside)
	}
	if s.Egress != "" {
		address := &net.UnixAddr{Name: filepath.Join(s.Egress, containernet.DatagramSocket), Net: "unixpacket"}
		if conn, err := net.DialUnix(address.Net, nil, address); err == nil {
			c.outside = conn
			go c.receive(conn)
		}
	}
	if c.inside == nil && c.outside == nil {
		return nil, unix.ENETUNREACH
	}
	return c, nil
}

func (c *carrier) receive(conn *net.UnixConn) {
	message, control := make([]byte, containernet.DatagramHeader+containernet.MaxDatagram), make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	for {
		n, controlled, _, _, err := conn.ReadMsgUnix(message, control)
		if err != nil {
			return
		}
		if n < containernet.DatagramHeader || conn == c.inside && c.martian(unpack(message).Addr(), control[:controlled]) {
			continue
		}
		select {
		case c.messages <- bytes.Clone(message[:n]):
		case <-c.closed:
			return
		}
	}
}

// martian says that a datagram between sockets names a source that its sender cannot have: only this supervisor sends from the container's addresses, and another only from a container's.
func (c *carrier) martian(from netip.Addr, control []byte) bool {
	var own bool
	if messages, err := unix.ParseSocketControlMessage(control); err == nil && len(messages) == 1 {
		cred, err := unix.ParseUnixCredentials(&messages[0])
		own = err == nil && cred.Pid == c.s.pid
	}
	return !own && (from == c.s.Address || !internal.Contains(from))
}

func (c *carrier) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	select {
	case message := <-c.messages:
		return copy(b, message[containernet.DatagramHeader:]), unpack(message), nil
	case <-c.closed:
		return 0, netip.AddrPort{}, net.ErrClosed
	}
}

func (c *carrier) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	dirs := c.s.dirs(to.Addr())
	if dirs == nil {
		if c.outside != nil {
			containernet.SendOrDrop(c.outside, append(pack(to), b...), nil)
		}
		return len(b), nil
	}
	source := c.s.Address
	if to.Addr().IsLoopback() {
		source = loopback
	}
	message, file := append(pack(netip.AddrPortFrom(source, c.port)), b...), containernet.DatagramName+strconv.Itoa(int(to.Port()))
	raw, err := c.inside.SyscallConn()
	if err != nil {
		return 0, err
	}
	raw.Write(func(fd uintptr) bool {
		for _, dir := range dirs {
			// A socket that is full drops the datagram, as a full UDP path would.
			if err = unix.Sendto(int(fd), message, unix.MSG_DONTWAIT, &unix.SockaddrUnix{Name: filepath.Join(dir, file)}); err != unix.ENOENT && err != unix.ECONNREFUSED {
				break
			}
		}
		return true
	})
	if err == unix.ENOENT || err == unix.ECONNREFUSED {
		return 0, unix.ECONNREFUSED
	}
	return len(b), nil
}

func (c *carrier) Close() error {
	c.once.Do(func() {
		close(c.closed)
		if c.inside != nil {
			// Removed while the socket lives, the file is not yet another socket's.
			c.s.mu.Lock()
			unix.Unlink(c.inside.LocalAddr().String())
			c.s.mu.Unlock()
			c.inside.Close()
		}
		if c.outside != nil {
			c.outside.Close()
		}
	})
	return nil
}

func pack(address netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(address.Addr().AsSlice(), address.Port())
}

func unpack(header []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(header)), binary.BigEndian.Uint16(header[net.IPv4len:]))
}

func (s *sockets) Refused(to netip.Addr) error {
	switch {
	case s.dirs(to) != nil:
		return nil
	case to.IsLoopback() || to.IsUnspecified() || internal.Contains(to):
		return unix.ECONNREFUSED
	case s.Egress == "":
		return unix.ENETUNREACH
	}
	return nil
}
