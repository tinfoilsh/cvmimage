package inet

import (
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// abstract is how x/sys writes the NUL that starts an abstract name; a socket without a name reads as it alone.
const abstract = "@"

type place struct {
	inside bool
	port   uint16
}

type connection struct {
	socket uint64
	to     netip.AddrPort
}

func (s *sockets) Socket() (int, error) {
	return unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
}

func (s *sockets) Bind(fd int, local netip.AddrPort) error {
	return s.bindFile(fd, local.Addr(), strconv.Itoa(int(local.Port())))
}

// bindFile binds fd to the file that stands for a port at an address of the container.
func (s *sockets) bindFile(fd int, local netip.Addr, file string) error {
	if s.Dir == "" {
		return unix.EADDRNOTAVAIL
	}
	dir := containernet.ListenersDir
	if local.IsLoopback() {
		dir = containernet.LoopbackDir
	}
	address := &unix.SockaddrUnix{Name: filepath.Join(s.Dir, dir, file)}
	s.mu.Lock()
	defer s.mu.Unlock()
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

func (s *sockets) bound(name string) (port uint16, inside, ok bool) {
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

// dirs gives the directories whose sockets stand for the ports of an address that the container reaches inside the CVM, the first to try first.
func (s *sockets) dirs(ip netip.Addr) []string {
	switch {
	case s.Dir != "" && (ip.IsLoopback() || ip.IsUnspecified()):
		return []string{filepath.Join(s.Dir, containernet.LoopbackDir), filepath.Join(s.Dir, containernet.ListenersDir)}
	case ip == s.Address:
		return []string{filepath.Join(s.Dir, containernet.ListenersDir)}
	case s.Peers != "" && unix.Access(filepath.Join(s.Peers, ip.String()), unix.F_OK) == nil:
		return []string{filepath.Join(s.Peers, ip.String())}
	}
	return nil
}

func (s *sockets) Connect(fd int, to netip.AddrPort, waiting func() bool) error {
	ip, port := to.Addr(), strconv.Itoa(int(to.Port()))
	inside := ip.IsLoopback() || ip.IsUnspecified()
	var paths []string
	var outside bool
	switch fixed, dirs := s.Fixed[to], s.dirs(ip); {
	case fixed != "":
		paths = []string{fixed}
	case dirs != nil:
		for _, dir := range dirs {
			paths = append(paths, filepath.Join(dir, port))
		}
	case inside || internal.Contains(ip) || s.Egress == "":
		return unix.ENETUNREACH
	default:
		outside = true
	}
	block := blocking(fd)
	var err error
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
		// The relay reaches the destination before the socket is connected.
		if _, err := unix.Getpeername(fd); err == nil {
			return unix.EISCONN
		}
		if err := s.through(fd, to); err != nil {
			return err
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
		case unix.EAGAIN, unix.EINTR:
			switch {
			case !waiting():
				return unix.EINTR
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

// through has the relay reach an address outside the CVM, then connects fd to a socket whose other end it passes to the relay. It goes on whatever becomes of its caller.
func (s *sockets) through(fd int, to netip.AddrPort) error {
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
func (s *sockets) note(fd int, name string, to netip.AddrPort) {
	if port, inside, ok := s.bound(name); ok {
		cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
		s.mu.Lock()
		s.connections[place{inside, port}] = connection{cookie, to}
		s.mu.Unlock()
	}
}

func (s *sockets) connected(fd int, port uint16, inside bool, peer string) (local, remote netip.AddrPort) {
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

func (s *sockets) Addresses(fd int) (local, remote netip.AddrPort, ok bool) {
	name, _ := nameOf(unix.Getsockname, fd)
	source, destination, connecting := client(name)
	port, inside, listening := s.bound(name)
	if !connecting && !listening {
		return local, remote, false
	}
	peer, err := nameOf(unix.Getpeername, fd)
	switch {
	case connecting && err == nil:
		return source, destination, true
	case connecting:
		return source, remote, true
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
			return local, made.to, true
		}
		local, remote = s.connected(fd, port, inside, peer)
	case inside:
		local = netip.AddrPortFrom(loopback, port)
	default:
		local = netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	}
	return local, remote, true
}
