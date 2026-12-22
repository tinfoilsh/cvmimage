package inetshim

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/sys/unix"
)

type stashed struct {
	listener uint64
	fd       int
	at       time.Time
}

func (c *call) socket() (int64, error) {
	flags := int(int32(c.args[1]))
	kind, protocol := flags&sockTypeMask, int(int32(c.args[2]))
	switch {
	case flags&^(sockTypeMask|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC) != 0, kind >= sockMax:
		return 0, unix.EINVAL
	// A raw socket takes a capability that no program has here, and so does the packet socket that Linux still makes of this kind.
	case kind == unix.SOCK_PACKET:
		return 0, unix.EPERM
	case protocol < 0, protocol >= protocolMax:
		return 0, unix.EINVAL
	case kind == unix.SOCK_DGRAM && (protocol == 0 || protocol == unix.IPPROTO_UDP):
		return c.open(flags)
	case kind == unix.SOCK_STREAM && (protocol == 0 || protocol == unix.IPPROTO_TCP):
	case kind == unix.SOCK_RAW && protocol != 0:
		return 0, unix.EPERM
	case kind == unix.SOCK_STREAM, kind == unix.SOCK_DGRAM, kind == unix.SOCK_RAW:
		return 0, unix.EPROTONOSUPPORT
	default:
		return 0, unix.ESOCKTNOSUPPORT
	}
	s := c.s
	fd, err := s.network.Socket()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	unix.SetNonblock(fd, flags&unix.SOCK_NONBLOCK != 0)
	cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	s.mu.Lock()
	delete(s.known, s.fresh[s.next])
	s.fresh[s.next], s.known[cookie] = cookie, struct{}{}
	s.next = (s.next + 1) % freshLimit
	s.mu.Unlock()
	if err := c.install(fd, flags); err != nil {
		return 0, err
	}
	return 0, errDone
}

func (c *call) bind() (int64, error) {
	family, local, malformed := c.address(c.args[1], c.args[2])
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	s := c.s
	_, _, kind := s.addresses(fd)
	// A UDP socket may take the addresses of many hosts for its own.
	shared := kind == unix.SOCK_DGRAM && (local.Addr().IsMulticast() || local.Addr() == broadcast)
	switch {
	case kind == 0:
		return 0, errProceed
	// For Linux an unspecified family with no address is this one.
	case malformed != nil && (malformed != unix.EAFNOSUPPORT || family != unix.AF_UNSPEC || !local.Addr().IsUnspecified()):
		return 0, malformed
	case !shared && !local.Addr().IsLoopback() && !local.Addr().IsUnspecified() && local.Addr() != s.address:
		return 0, unix.EADDRNOTAVAIL
	}
	done, err := c.turn(fd)
	if err != nil {
		return 0, err
	}
	defer done()
	if !c.repeated() {
		if bound, _, _ := s.addresses(fd); bound.Port() != 0 {
			return 0, unix.EINVAL
		}
		if kind == unix.SOCK_DGRAM {
			err = s.bindDatagram(fd, local)
		} else {
			// As with Linux, any port will do until none is left.
			for range ephemeralCount {
				chosen := local
				if local.Port() == 0 {
					chosen = netip.AddrPortFrom(local.Addr(), s.Ephemeral())
				}
				if err = s.network.Bind(fd, chosen); !errors.Is(err, unix.EADDRINUSE) || local.Port() != 0 {
					break
				}
			}
		}
		if err != nil {
			return 0, err
		}
		c.did()
	}
	return 0, nil
}

func (c *call) connect() (int64, error) {
	family, to, malformed := c.address(c.args[1], c.args[2])
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	s := c.s
	_, remote, kind := s.addresses(fd)
	switch {
	case kind == 0:
		return 0, errProceed
	case kind == unix.SOCK_DGRAM && family == unix.AF_UNSPEC:
		return 0, s.associate(fd, netip.AddrPort{})
	case kind == unix.SOCK_DGRAM && malformed == nil:
		return 0, s.associate(fd, to)
	case kind == unix.SOCK_DGRAM:
		return 0, malformed
	case family == unix.AF_UNSPEC && !remote.IsValid():
		return 0, nil
	// Only the socket that stands for a TCP one can end its connection.
	case family == unix.AF_UNSPEC:
		return 0, errProceed
	// As with Linux, a socket that is connected or listens says so before it looks at the address.
	case malformed != nil && (remote.IsValid() || listening(fd)):
		return 0, unix.EISCONN
	case malformed != nil:
		return 0, malformed
	}
	if !c.wait {
		return 0, errWait
	}
	done, err := c.turn(fd)
	if err != nil {
		return 0, err
	}
	defer done()
	if !c.repeated() {
		var signaled bool
		waiting := func() bool {
			signaled = c.valid() && c.interrupted()
			return !signaled && c.valid()
		}
		if err = s.network.Connect(fd, to, waiting); err != nil {
			// A connect that a signal ended is made again once the caller has taken the signal.
			if signaled {
				err = restart
			}
			return 0, err
		}
		c.did()
	}
	return 0, nil
}

func listening(fd int) bool {
	accepts, _ := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	return accepts != 0
}

// accept has the socket's turn whenever it looks for a connection, and takes one only after it has seen it: no other call takes it first, so the caller's own socket never has the supervisor wait in the kernel. This holds for a filter that notifies of every accept, as Filter's does.
func (c *call) accept() (int64, error) {
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	s := c.s
	var flags int
	if c.number == unix.SYS_ACCEPT4 {
		flags = int(int32(c.args[3]))
	}
	switch _, _, kind := s.addresses(fd); {
	case kind == 0:
		return 0, errProceed
	case flags&^(unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC) != 0:
		return 0, unix.EINVAL
	case kind == unix.SOCK_DGRAM:
		return 0, unix.EOPNOTSUPP
	case !listening(fd):
		return 0, errProceed
	}
	wait := blocking(fd)
	if wait && !c.wait {
		return 0, errWait
	}
	done, err := c.turn(fd)
	if err != nil {
		return 0, err
	}
	defer done()
	// The call that had the turn before may have left a connection its caller did not stay for.
	conn := s.take(fd)
	switch {
	case conn >= 0:
		unix.SetNonblock(conn, flags&unix.SOCK_NONBLOCK != 0)
	case wait:
		if err := c.ready(fd); err != nil {
			return 0, err
		}
	case !hungUp(fd, unix.POLLIN):
		return 0, unix.EAGAIN
	}
	if conn < 0 {
		if conn, _, err = unix.Accept4(fd, unix.SOCK_CLOEXEC|flags&unix.SOCK_NONBLOCK); err != nil {
			return 0, err
		}
	}
	if c.args[1] != 0 {
		_, remote, _ := s.network.Addresses(conn)
		// As with Linux, a caller with no room for the address loses the connection.
		if err = c.putAddress(remote, c.args[1], c.args[2]); err != nil && err != errDone && c.valid() {
			unix.Close(conn)
			return 0, err
		}
	}
	if err == nil {
		err = c.install(conn, flags)
	}
	if err != nil {
		s.keep(fd, conn)
		return 0, err
	}
	unix.Close(conn)
	return 0, errDone
}

// keep holds conn for the listener's next accept: a signal can take the caller out of its call after the connection is taken.
func (s *Supervisor) keep(listener, conn int) {
	cookie, _ := unix.GetsockoptUint64(listener, unix.SOL_SOCKET, unix.SO_COOKIE)
	s.mu.Lock()
	s.stash = append(s.stash, stashed{cookie, conn, time.Now()})
	s.mu.Unlock()
	time.AfterFunc(stashLimit, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stash = slices.DeleteFunc(s.stash, func(kept stashed) bool {
			old := time.Since(kept.at) >= stashLimit
			if old {
				unix.Close(kept.fd)
			}
			return old
		})
	})
}

func (s *Supervisor) take(listener int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.stash) == 0 {
		return -1
	}
	cookie, _ := unix.GetsockoptUint64(listener, unix.SOL_SOCKET, unix.SO_COOKIE)
	for i, kept := range s.stash {
		if kept.listener == cookie {
			s.stash = slices.Delete(s.stash, i, i+1)
			return kept.fd
		}
	}
	return -1
}

// addresses gives a socket's addresses and its kind, which is 0 for one that is not the supervisor's.
func (s *Supervisor) addresses(fd int) (local, remote netip.AddrPort, kind int) {
	s.mu.Lock()
	d := s.datagram(fd)
	if d != nil {
		local, remote = d.local, d.remote
	}
	s.mu.Unlock()
	if d != nil {
		return local, remote, unix.SOCK_DGRAM
	}
	if local, remote, ok := s.network.Addresses(fd); ok {
		return local, remote, unix.SOCK_STREAM
	}
	cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	s.mu.Lock()
	_, fresh := s.known[cookie]
	s.mu.Unlock()
	if fresh {
		return unbound, remote, unix.SOCK_STREAM
	}
	return local, remote, 0
}

func (c *call) name(peer bool) (int64, error) {
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	local, remote, kind := c.s.addresses(fd)
	switch {
	case kind == 0:
		return 0, errProceed
	case !peer:
		return 0, c.putAddress(local, c.args[1], c.args[2])
	case !remote.IsValid() || remote.Port() == 0:
		return 0, unix.ENOTCONN
	}
	return 0, c.putAddress(remote, c.args[1], c.args[2])
}

// optional says whether a socket of this kind has options of a level that is not the socket's own.
func optional(kind int, level int32) bool {
	return level == unix.IPPROTO_IP || kind == unix.SOCK_STREAM && level == unix.IPPROTO_TCP || kind == unix.SOCK_DGRAM && level == unix.IPPROTO_UDP
}

func (c *call) setsockopt() (int64, error) {
	level := int32(c.args[1])
	if level == unix.SOL_SOCKET && int32(c.args[2]) != unix.SO_REUSEPORT {
		return 0, errProceed
	}
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	switch _, _, kind := c.s.addresses(fd); {
	case kind == 0:
		return 0, errProceed
	case level == unix.SOL_SOCKET && int32(c.args[4]) < unix.SizeofInt:
		return 0, unix.EINVAL
	// Only sockets of the internet families take the option.
	case level == unix.SOL_SOCKET:
		return 0, nil
	case !optional(kind, level):
		return 0, unix.ENOPROTOOPT
	}
	return 0, nil
}

func (c *call) getsockopt() (int64, error) {
	level, name := int32(c.args[1]), int32(c.args[2])
	if level == unix.SOL_SOCKET && name != unix.SO_DOMAIN && name != unix.SO_TYPE && name != unix.SO_PROTOCOL && name != unix.SO_ERROR {
		return 0, errProceed
	}
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if name == unix.SO_ERROR && level == unix.SOL_SOCKET {
		if listening(fd) {
			return 0, errProceed
		}
		// A connect that a signal interrupted goes on: the socket has no error to read until that is over.
		done, err := c.turn(fd)
		if err != nil {
			return 0, err
		}
		done()
		return 0, errProceed
	}
	_, _, kind := c.s.addresses(fd)
	protocol := unix.IPPROTO_TCP
	switch kind {
	case 0:
		return 0, errProceed
	case unix.SOCK_DGRAM:
		protocol = unix.IPPROTO_UDP
	}
	value := make([]byte, maxOption)
	if level == unix.SOL_SOCKET {
		answer := map[int32]int32{unix.SO_DOMAIN: unix.AF_INET, unix.SO_TYPE: int32(kind), unix.SO_PROTOCOL: int32(protocol)}[name]
		value = bytesOf(&answer)
	} else if !optional(kind, level) {
		return 0, unix.EOPNOTSUPP
	}
	room, err := c.room(c.args[4])
	if err != nil {
		return 0, err
	}
	size := min(room, uint32(len(value)))
	if err := c.write(c.args[3], value[:size]); err != nil {
		return 0, err
	}
	return 0, c.write(c.args[4], bytesOf(&size))
}
