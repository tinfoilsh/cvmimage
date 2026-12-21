package inet

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// abstract is how x/sys writes the NUL that starts an abstract name; a socket without a name reads as it alone.
const abstract = "@"

type stashed struct {
	listener uint64
	fd       int
	at       time.Time
}

type place struct {
	inside bool
	port   uint16
}

type connection struct {
	socket uint64
	to     netip.AddrPort
}

func (c *call) socket() (int64, error) {
	flags := int(int32(c.args[1]))
	kind, protocol := flags&^(unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC), int(int32(c.args[2]))
	switch {
	case kind == unix.SOCK_DGRAM && (protocol == 0 || protocol == unix.IPPROTO_UDP):
		return c.open(flags)
	case kind != unix.SOCK_STREAM || protocol != 0 && protocol != unix.IPPROTO_TCP:
		return 0, unix.EPROTONOSUPPORT
	}
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC|flags&unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if err := c.install(fd, flags); err != nil {
		return 0, err
	}
	return 0, errDone
}

func (c *call) bind() (int64, error) {
	family, local := c.address(c.args[1], c.args[2])
	if family != unix.AF_INET {
		return 0, errProceed
	}
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	s := c.s
	dir := containernet.ListenersDir
	switch ip := local.Addr(); {
	case ip.IsLoopback():
		dir = containernet.LoopbackDir
	case !ip.IsUnspecified() && ip != s.Address:
		return 0, unix.EADDRNOTAVAIL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d := s.datagram(fd); d != nil {
		if local.Port() == 0 {
			local = netip.AddrPortFrom(local.Addr(), s.ephemeral())
		}
		d.local = local
		return 0, nil
	}
	name, _ := nameOf(unix.Getsockname, fd)
	if port, _, ok := s.bound(name); ok {
		if local.Port() != 0 && local.Port() != port {
			return 0, unix.EINVAL
		}
		return 0, nil
	}
	if local.Port() != 0 {
		return 0, s.bindPort(fd, dir, local.Port())
	}
	for range bindAttempts {
		if err = s.bindPort(fd, dir, s.ephemeral()); err != unix.EADDRINUSE {
			break
		}
	}
	return 0, err
}

func (s *Supervisor) bindPort(fd int, dir string, port uint16) error {
	if s.Dir == "" {
		return unix.EADDRNOTAVAIL
	}
	address := &unix.SockaddrUnix{Name: filepath.Join(s.Dir, dir, strconv.Itoa(int(port)))}
	err := unix.Bind(fd, address)
	if err != unix.EADDRINUSE {
		return err
	}
	// A datagram socket cannot connect to a live stream socket, and trying leaves no trace on one.
	probe, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(probe)
	if unix.Connect(probe, address) != unix.ECONNREFUSED {
		return unix.EADDRINUSE
	}
	unix.Unlink(address.Name)
	return unix.Bind(fd, address)
}

func (s *Supervisor) bound(name string) (port uint16, inside, ok bool) {
	rest, under := strings.CutPrefix(name, s.Dir+"/")
	dir, file, _ := strings.Cut(rest, "/")
	number, err := strconv.ParseUint(file, 10, 16)
	if s.Dir == "" || !under || err != nil || dir != containernet.ListenersDir && dir != containernet.LoopbackDir {
		return 0, false, false
	}
	return uint16(number), dir == containernet.LoopbackDir, true
}

func client(name string) (source, destination netip.AddrPort, ok bool) {
	rest, named := strings.CutPrefix(name, abstract+containernet.ClientName)
	from, to, _ := strings.Cut(rest, "/")
	source, sourceErr := netip.ParseAddrPort(from)
	destination, destinationErr := netip.ParseAddrPort(to)
	return source, destination, named && sourceErr == nil && destinationErr == nil
}

func nameOf(get func(int) (unix.Sockaddr, error), fd int) (string, error) {
	address, err := get(fd)
	if named, ok := address.(*unix.SockaddrUnix); ok && named.Name != abstract {
		return named.Name, err
	}
	return "", err
}

func (c *call) connect() (int64, error) {
	family, to := c.address(c.args[1], c.args[2])
	if family != unix.AF_INET && family != unix.AF_UNSPEC {
		return 0, errProceed
	}
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if ours, err := c.s.associate(fd, to); ours {
		return 0, err
	}
	if family != unix.AF_INET {
		return 0, errProceed
	}
	return 0, c.dial(fd, to)
}

func (c *call) dial(fd int, to netip.AddrPort) error {
	s := c.s
	ip, port := to.Addr(), strconv.Itoa(int(to.Port()))
	inside := ip.IsLoopback() || ip.IsUnspecified()
	var paths []string
	var outside bool
	switch fixed := s.Fixed[to]; {
	case fixed != "":
		paths = []string{fixed}
	case inside && s.Dir != "":
		paths = []string{filepath.Join(s.Dir, containernet.LoopbackDir, port), filepath.Join(s.Dir, containernet.ListenersDir, port)}
	case ip == s.Address:
		paths = []string{filepath.Join(s.Dir, containernet.ListenersDir, port)}
	case s.Peers != "" && unix.Access(filepath.Join(s.Peers, ip.String()), unix.F_OK) == nil:
		paths = []string{filepath.Join(s.Peers, ip.String(), port)}
	case inside || internal.Contains(ip) || s.Egress == "":
		return unix.ENETUNREACH
	default:
		outside = true
	}
	block := blocking(fd)
	if (block || outside) && !c.wait {
		return errWait
	}
	done, err := c.turn(fd)
	if err != nil {
		return err
	}
	defer done()
	source := s.Address
	if inside {
		source = loopback
	}
	// The name is how both ends learn their addresses, so the caller's own choice of one is not connected.
	name, _ := nameOf(unix.Getsockname, fd)
	claim, _, claimed := client(name)
	_, _, listening := s.bound(name)
	switch {
	case name == "":
		for range bindAttempts {
			name = abstract + containernet.ClientName + netip.AddrPortFrom(source, s.ephemeral()).String() + "/" + to.String()
			if err = unix.Bind(fd, &unix.SockaddrUnix{Name: name}); err != unix.EADDRINUSE {
				break
			}
		}
		if err != nil {
			return err
		}
	case claimed && claim.Addr() != source, !claimed && !listening:
		return unix.EINVAL
	}
	if outside {
		// The relay reaches the destination before the socket is connected; an attempt of this call that a signal cut short may have got that far.
		if _, err := unix.Getpeername(fd); err != nil {
			if err := s.through(fd, to); err != nil {
				return err
			}
		} else if _, destination, ok := client(name); ok && destination != to {
			return unix.EISCONN
		}
		s.note(fd, name, to)
		return nil
	}
	if block {
		// A full listener holds a blocking socket in connect for its send timeout, which is cut to a slice for as long as the supervisor connects.
		limit, err := unix.GetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO)
		if err != nil {
			return err
		}
		short := unix.NsecToTimeval(int64(slice))
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &short)
		defer unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, limit)
	}
	deadline := time.Now().Add(connectLimit)
	for {
		for _, path := range paths {
			if err = unix.Connect(fd, &unix.SockaddrUnix{Name: path}); err != unix.ENOENT && err != unix.ECONNREFUSED {
				break
			}
		}
		switch err {
		case nil:
			s.note(fd, name, to)
			return nil
		case unix.ENOENT:
			return unix.ECONNREFUSED
		case unix.EISCONN:
			// An attempt of this call that a signal cut short has connected the socket.
			if _, destination, ok := client(name); !ok || destination == to {
				return nil
			}
			return err
		case unix.EAGAIN, unix.EINTR:
			switch {
			case !c.wait:
				return errWait
			case !c.valid():
				return errDone
			case time.Now().After(deadline):
				return unix.ETIMEDOUT
			case !block:
				time.Sleep(retry)
			}
		default:
			return err
		}
	}
}

// through has the relay reach an address outside the CVM, then connects fd to a socket whose other end it passes to the relay. It goes on whatever becomes of its caller: a call that a signal restarts finds fd connected, or asks again.
func (s *Supervisor) through(fd int, to netip.AddrPort) error {
	relay, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(relay)
	limit := unix.NsecToTimeval(int64(connectLimit))
	unix.SetsockoptTimeval(relay, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &limit)
	answer := []byte(containernet.StreamRequest + " " + to.String() + "\n")
	if unix.Connect(relay, &unix.SockaddrUnix{Name: filepath.Join(s.Egress, containernet.StreamSocket)}) != nil || unix.Send(relay, answer, unix.MSG_NOSIGNAL) != nil {
		return unix.ECONNREFUSED
	}
	for {
		n, err := unix.Read(relay, answer[:1])
		if err == unix.EINTR {
			continue
		}
		if err != nil || n == 0 {
			return unix.ECONNREFUSED
		}
		break
	}
	if answer[0] != containernet.StreamConnected {
		return unix.Errno(answer[0])
	}
	listener, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(listener)
	// Bound to no name of its own, the listener is given an abstract one that nothing else has.
	if err := unix.Bind(listener, &unix.SockaddrUnix{}); err != nil {
		return err
	}
	if err := unix.Listen(listener, 1); err != nil {
		return err
	}
	name, err := unix.Getsockname(listener)
	if err != nil {
		return err
	}
	if err := unix.Connect(fd, name); err != nil {
		return err
	}
	end, _, err := unix.Accept4(listener, unix.SOCK_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(end)
	return unix.Sendmsg(relay, answer[:1], unix.UnixRights(end), nil, 0)
}

// note keeps where a socket that was bound like a listener then connected.
func (s *Supervisor) note(fd int, name string, to netip.AddrPort) {
	if port, inside, ok := s.bound(name); ok {
		cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
		s.mu.Lock()
		s.connections[place{inside, port}] = connection{cookie, to}
		s.mu.Unlock()
	}
}

func (c *call) accept() (int64, error) {
	fd, err := c.dup()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	s := c.s
	name, _ := nameOf(unix.Getsockname, fd)
	port, inside, ok := s.bound(name)
	if !ok {
		return 0, errProceed
	}
	var flags int
	if c.number == unix.SYS_ACCEPT4 {
		flags = int(int32(c.args[3]))
	}
	conn := s.take(fd)
	if conn >= 0 {
		unix.SetNonblock(conn, flags&unix.SOCK_NONBLOCK != 0)
	} else {
		if blocking(fd) {
			if !c.wait {
				return 0, errWait
			}
			// One call at a time waits and accepts, so none sleeps in accept for a connection that another took.
			done, err := c.turn(fd)
			if err != nil {
				return 0, err
			}
			defer done()
			if err := c.ready(fd); err != nil {
				return 0, err
			}
		}
		if conn, _, err = unix.Accept4(fd, unix.SOCK_CLOEXEC|flags&unix.SOCK_NONBLOCK); err != nil {
			return 0, err
		}
	}
	peer, _ := nameOf(unix.Getpeername, conn)
	_, remote := s.connected(conn, port, inside, peer)
	if err = c.putAddress(remote, c.args[1], c.args[2]); err == nil {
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

func (s *Supervisor) connected(fd int, port uint16, inside bool, peer string) (local, remote netip.AddrPort) {
	// The credentials are those of whoever connected, and only this supervisor's names are believed.
	cred, _ := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	own := cred.Pid == s.pid
	source, destination, claimed := client(peer)
	from, peerInside, file := s.bound(peer)
	if file {
		s.mu.Lock()
		destination = s.connections[place{peerInside, from}].to
		s.mu.Unlock()
	}
	local = netip.AddrPortFrom(s.Address, port)
	if inside || own && (file && peerInside || (claimed || file) && destination.Addr().IsLoopback()) {
		local = netip.AddrPortFrom(loopback, port)
	}
	remote = netip.AddrPortFrom(s.Portal, uint16(ephemeralFirst+cookie%ephemeralCount))
	switch {
	case !own:
		return local, remote
	case claimed:
		return local, source
	case file:
		return local, netip.AddrPortFrom(local.Addr(), from)
	}
	return local, netip.AddrPortFrom(local.Addr(), remote.Port())
}

func (s *Supervisor) addresses(fd int) (local, remote netip.AddrPort, kind int) {
	name, _ := nameOf(unix.Getsockname, fd)
	source, destination, connecting := client(name)
	port, inside, listening := s.bound(name)
	if !connecting && !listening {
		if name != "" {
			return local, remote, 0
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		d := s.datagram(fd)
		if d == nil {
			return local, remote, 0
		}
		if local = d.local; !local.IsValid() {
			local = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
		}
		return local, d.remote, unix.SOCK_DGRAM
	}
	peer, err := nameOf(unix.Getpeername, fd)
	switch {
	case connecting && err == nil:
		return source, destination, unix.SOCK_STREAM
	case connecting:
		return source, remote, unix.SOCK_STREAM
	case err == nil:
		cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
		s.mu.Lock()
		made := s.connections[place{inside, port}]
		s.mu.Unlock()
		if made.to.IsValid() && made.socket == cookie {
			local = netip.AddrPortFrom(s.Address, port)
			if inside || made.to.Addr().IsLoopback() || made.to.Addr().IsUnspecified() {
				local = netip.AddrPortFrom(loopback, port)
			}
			return local, made.to, unix.SOCK_STREAM
		}
		local, remote = s.connected(fd, port, inside, peer)
	case inside:
		local = netip.AddrPortFrom(loopback, port)
	default:
		local = netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	}
	return local, remote, unix.SOCK_STREAM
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
	case !remote.IsValid():
		return 0, unix.ENOTCONN
	}
	return 0, c.putAddress(remote, c.args[1], c.args[2])
}

func (c *call) setsockopt() (int64, error) {
	switch level := int32(c.args[1]); {
	case level == unix.IPPROTO_IP, level == unix.IPPROTO_TCP, level == unix.IPPROTO_UDP, level == unix.IPPROTO_IPV6:
		return 0, nil
	case level == unix.SOL_SOCKET && int32(c.args[2]) == unix.SO_REUSEPORT:
		// AF_UNIX sockets refuse the option.
		return 0, nil
	}
	return 0, errProceed
}

func (c *call) getsockopt() (int64, error) {
	var value []byte
	switch int32(c.args[1]) {
	case unix.IPPROTO_IP, unix.IPPROTO_TCP, unix.IPPROTO_UDP, unix.IPPROTO_IPV6:
		value = make([]byte, maxOption)
	case unix.SOL_SOCKET:
		option := int32(c.args[2])
		if option != unix.SO_DOMAIN && option != unix.SO_TYPE && option != unix.SO_PROTOCOL && option != unix.SO_ERROR {
			return 0, errProceed
		}
		fd, err := c.dup()
		if err != nil {
			return 0, err
		}
		defer unix.Close(fd)
		if option == unix.SO_ERROR {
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
		answer := map[int32]int32{unix.SO_DOMAIN: unix.AF_INET, unix.SO_TYPE: int32(kind), unix.SO_PROTOCOL: int32(protocol)}[option]
		value = bytesOf(&answer)
	default:
		return 0, errProceed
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
