package inetshim

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sourceSize is that of a datagram's source as pack writes it.
const sourceSize = net.IPv4len + 2

var (
	loopback  = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	broadcast = netip.AddrFrom4([4]byte{255, 255, 255, 255})
	unbound   = netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
)

// A datagram is a UDP socket: the caller holds one end of a pair, the supervisor the other and the addresses.
type datagram struct {
	// bound is what bind fixed of local, which is all that outlasts a connection: an address that is not unspecified, a port that is not 0.
	bound, local, remote netip.AddrPort
	app                  *os.File
	conn                 Conn
	// end is the supervisor's end of the pair, until gone says that it is closed.
	end  int
	gone bool
}

func (s *Supervisor) datagram(fd int) *datagram {
	if len(s.datagrams) == 0 {
		return nil
	}
	cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	return s.datagrams[cookie]
}

func (c *call) open(flags int) (int64, error) {
	s := c.s
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(pair[0])
	unix.SetNonblock(pair[0], flags&unix.SOCK_NONBLOCK != 0)
	// The time that each datagram then comes with tells an empty one from the end of them.
	unix.SetsockoptInt(pair[1], unix.SOL_SOCKET, unix.SO_TIMESTAMP, 1)
	cookie, _ := unix.GetsockoptUint64(pair[0], unix.SOL_SOCKET, unix.SO_COOKIE)
	d := &datagram{bound: unbound, local: unbound, app: os.NewFile(uintptr(pair[1]), "datagram"), end: pair[1]}
	s.mu.Lock()
	s.datagrams[cookie] = d
	s.mu.Unlock()
	err = c.install(pair[0], flags)
	// Without a caller to hold the other end, this ends at once and forgets the socket.
	go s.copyOut(cookie, d)
	if err != nil {
		return 0, err
	}
	return 0, errDone
}

func (s *Supervisor) copyOut(cookie uint64, d *datagram) {
	// One byte more than a datagram holds tells a longer send, which is dropped, from the longest.
	// The room for a time is room for nothing else: a descriptor that the caller found a way to send stays with it.
	message, stamp := make([]byte, maxDatagram+1), make([]byte, unix.CmsgSpace(int(unsafe.Sizeof(unix.Timeval{}))))
	raw, _ := d.app.SyscallConn()
	for {
		var n, stamped int
		var err error
		raw.Read(func(fd uintptr) bool {
			n, stamped, _, _, err = unix.Recvmsg(int(fd), message, stamp, 0)
			return err != unix.EAGAIN && err != unix.EINTR
		})
		// A caller that closes its socket with something unread has the supervisor's end told so, once, before what it sent last.
		if err == unix.ECONNRESET {
			continue
		}
		// Only a datagram has a time: with none, the caller has closed the socket or shut it down for sending.
		if err != nil || stamped == 0 {
			break
		}
		s.mu.Lock()
		remote := d.remote
		s.mu.Unlock()
		switch {
		case !remote.IsValid() || n > maxDatagram:
		case s.network.Refused(remote.Addr()) != nil:
			refuse(d)
		default:
			s.send(d, remote, message[:n])
		}
	}
	// A socket that sends no more still receives, until it is closed.
	for !hungUp(d.end, 0) {
		time.Sleep(slice)
	}
	s.mu.Lock()
	delete(s.datagrams, cookie)
	conn := d.conn
	d.gone = true
	s.mu.Unlock()
	d.app.Close()
	if conn != nil {
		conn.Close()
	}
}

// refuse has the caller's next receive fail, as an ICMP error would: it is an empty datagram with an empty file.
func refuse(d *datagram) {
	if mark, err := unix.MemfdCreate("", unix.MFD_CLOEXEC); err == nil {
		sendOrDrop(d.app, nil, unix.UnixRights(mark))
		unix.Close(mark)
	}
}

func (s *Supervisor) copyIn(d *datagram, conn Conn) {
	message := make([]byte, maxDatagram)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(message)
		if err != nil {
			break
		}
		from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
		if !from.Addr().Is4() {
			continue
		}
		payload := message[:n]
		s.mu.Lock()
		remote := d.remote
		s.mu.Unlock()
		if remote.IsValid() {
			if from == remote {
				sendOrDrop(d.app, payload, nil)
			}
			continue
		}
		// The source travels as a descriptor of a file that holds it: a read without room for one loses it, recvfrom and recvmsg read it back.
		if source, err := unix.MemfdCreate("", unix.MFD_CLOEXEC); err == nil {
			unix.Pwrite(source, pack(from), 0)
			sendOrDrop(d.app, payload, unix.UnixRights(source))
			unix.Close(source)
		}
	}
	s.mu.Lock()
	if d.conn == conn {
		d.conn = nil
	}
	s.mu.Unlock()
	conn.Close()
}

// open gives a UDP socket the port it asks for, or one of its own for port 0, and what carries its datagrams. It fails for a port that is taken, and is called with the supervisor locked.
func (s *Supervisor) open(d *datagram, asked netip.AddrPort) error {
	for range ephemeralCount {
		local := asked
		if asked.Port() == 0 {
			local = netip.AddrPortFrom(asked.Addr(), s.Ephemeral())
		}
		conn, err := s.network.Datagrams(local)
		switch {
		case errors.Is(err, unix.EADDRINUSE) && asked.Port() == 0:
			continue
		case errors.Is(err, unix.EADDRINUSE):
			return unix.EADDRINUSE
		case err == nil:
			d.conn = conn
			go s.copyIn(d, conn)
		}
		d.local = local
		return nil
	}
	return unix.EADDRINUSE
}

func (s *Supervisor) send(d *datagram, to netip.AddrPort, payload []byte) error {
	s.mu.Lock()
	if !d.gone && d.conn == nil {
		s.open(d, d.local)
	}
	conn, gone, connected := d.conn, d.gone, d.remote == to
	s.mu.Unlock()
	switch {
	case gone:
		return unix.EPIPE
	case conn == nil:
		return unix.ENETUNREACH
	}
	if _, err := conn.WriteToUDPAddrPort(payload, to); connected && errors.Is(err, unix.ECONNREFUSED) {
		refuse(d)
	}
	return nil
}

func pack(address netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(address.Addr().AsSlice(), address.Port())
}

func unpack(header []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(header)), binary.BigEndian.Uint16(header[net.IPv4len:]))
}

func (s *Supervisor) bindDatagram(fd int, asked netip.AddrPort) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.datagram(fd)
	if d == nil {
		return unix.EBADF
	}
	err := s.open(d, asked)
	if err == nil {
		d.bound = asked
	}
	return err
}

// associate connects a UDP socket, or with no address ends its connection, and leaves it the addresses Linux would.
func (s *Supervisor) associate(fd int, to netip.AddrPort) error {
	// As on Linux, no address is this host's, and connecting needs only a route: a destination that refuses datagrams does so when one is sent.
	if to.IsValid() && to.Addr().IsUnspecified() {
		to = netip.AddrPortFrom(loopback, to.Port())
	}
	unreachable := to.IsValid() && errors.Is(s.network.Refused(to.Addr()), unix.ENETUNREACH)
	s.mu.Lock()
	d := s.datagram(fd)
	var released Conn
	var err error
	switch {
	case d == nil:
		err = errProceed
	case !to.IsValid():
		// A port that the socket did not ask for goes back with the connection, and so does what carried datagrams from it.
		if d.local, d.remote = d.bound, to; d.bound.Port() == 0 {
			released, d.conn = d.conn, nil
		}
	case unreachable:
		err = unix.ENETUNREACH
	default:
		if d.conn == nil {
			if err = s.open(d, d.local); err != nil {
				break
			}
		}
		if d.local.Addr().IsUnspecified() {
			source := s.address
			if to.Addr().IsLoopback() {
				source = loopback
			}
			d.local = netip.AddrPortFrom(source, d.local.Port())
		}
		d.remote = to
	}
	s.mu.Unlock()
	if released != nil {
		released.Close()
	}
	return err
}

// While there is no datagram socket at all, own leaves a call to the kernel without making a duplicate.
func (c *call) own() (int, *datagram, error) {
	s := c.s
	s.mu.Lock()
	none := len(s.datagrams) == 0
	s.mu.Unlock()
	if none {
		return -1, nil, errProceed
	}
	fd, err := c.dup()
	if err != nil {
		return -1, nil, err
	}
	s.mu.Lock()
	d := s.datagram(fd)
	s.mu.Unlock()
	if d == nil {
		unix.Close(fd)
		return -1, nil, errProceed
	}
	return fd, d, nil
}

// carry carries out a send or receive on one of the supervisor's datagram sockets, and leaves any other socket's to the kernel.
func (c *call) carry() (int64, error) {
	fd, d, err := c.own()
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	flags := int(int32(c.args[3]))
	if c.number == unix.SYS_SENDMSG || c.number == unix.SYS_RECVMSG {
		flags = int(int32(c.args[2]))
	}
	switch c.number {
	case unix.SYS_SENDTO:
		family, to, malformed := c.address(c.args[4], c.args[5])
		switch {
		case flags&unix.MSG_OOB != 0:
			return 0, unix.EOPNOTSUPP
		// For Linux a datagram to an address of unspecified family goes to that address.
		case malformed != nil && (malformed != unix.EAFNOSUPPORT || family != unix.AF_UNSPEC):
			return 0, malformed
		case c.args[2] > maxDatagram:
			return 0, unix.EMSGSIZE
		}
		return c.forward(d, to, []unix.RemoteIovec{{Base: uintptr(c.args[1]), Len: int(c.args[2])}})
	case unix.SYS_SENDMSG:
		return c.sendOne(d, c.args[1], flags)
	case unix.SYS_SENDMMSG:
		return c.batch(0, time.Time{}, func(at uint64, _ int) (int64, error) { return c.sendOne(d, at, flags) })
	case unix.SYS_RECVFROM:
		buffers := []unix.RemoteIovec{{Base: uintptr(c.args[1]), Len: int(min(c.args[2], maxDatagram))}}
		size, _, from, err := c.receive(fd, d, flags, buffers)
		if err != nil {
			return 0, err
		}
		return size, c.putAddress(from, c.args[4], c.args[5])
	case unix.SYS_RECVMSG:
		return c.receiveOne(fd, d, c.args[1], flags)
	}
	// As with Linux, recvmmsg waits for each message unless it is asked to wait for one, and looks at its time limit once it has a message.
	var limit unix.Timespec
	var until time.Time
	if c.args[4] != 0 {
		switch err := c.read(c.args[4], bytesOf(&limit)); {
		case err != nil:
			return 0, err
		case limit.Sec < 0 || limit.Nsec < 0 || limit.Nsec >= int64(time.Second):
			return 0, unix.EINVAL
		}
		until = time.Now().Add(time.Duration(limit.Nano()))
	}
	rest := 0
	if flags&unix.MSG_WAITFORONE != 0 {
		rest = unix.MSG_DONTWAIT
	}
	done, err := c.batch(rest, until, func(at uint64, more int) (int64, error) {
		return c.receiveOne(fd, d, at, more|flags)
	})
	if err == nil && done > 0 && c.args[4] != 0 {
		limit = unix.NsecToTimespec(max(0, time.Until(until).Nanoseconds()))
		err = c.write(c.args[4], bytesOf(&limit))
	}
	return done, err
}

// sendOne sends the message at an address in the caller's memory, to the socket's own destination when it names none.
func (c *call) sendOne(d *datagram, at uint64, flags int) (int64, error) {
	m, buffers, more, err := c.msghdr(at, maxDatagram)
	switch {
	case flags&unix.MSG_OOB != 0:
		return 0, unix.EOPNOTSUPP
	case err != nil:
		return 0, err
	}
	named := m.name != 0 && m.nameSize != 0
	family, to, malformed := c.address(m.name, uint64(m.nameSize))
	if !named {
		c.s.mu.Lock()
		to = d.remote
		c.s.mu.Unlock()
	}
	switch {
	case !named && !to.IsValid():
		return 0, unix.EDESTADDRREQ
	case named && malformed != nil && (malformed != unix.EAFNOSUPPORT || family != unix.AF_UNSPEC):
		return 0, malformed
	case more:
		return 0, unix.EMSGSIZE
	}
	return c.forward(d, to, buffers)
}

// batch runs one on each message of the caller's vector, the first as the call asks and the rest with the flags of rest besides and while it is not yet until, stores each result as that message's length, and gives how many succeeded.
func (c *call) batch(rest int, until time.Time, one func(at uint64, flags int) (int64, error)) (int64, error) {
	var done uint64
	for flags := 0; done < min(uint64(uint32(c.args[2])), maxVectors) && (done == 0 || until.IsZero() || time.Now().Before(until)); done, flags = done+1, rest {
		at := c.args[1] + done*uint64(unsafe.Sizeof(batched{}))
		size, err := one(at, flags)
		if err == nil {
			length := uint32(size)
			err = c.write(at+uint64(unsafe.Offsetof(batched{}.size)), bytesOf(&length))
		}
		switch {
		case err == errDone, err != nil && done == 0:
			return 0, err
		case err != nil:
			return int64(done), nil
		}
	}
	return int64(done), nil
}

func (c *call) forward(d *datagram, to netip.AddrPort, buffers []unix.RemoteIovec) (int64, error) {
	s := c.s
	// As with Linux, no address is this host's.
	if to.Addr().IsUnspecified() {
		to = netip.AddrPortFrom(loopback, to.Port())
	}
	refused := s.network.Refused(to.Addr())
	s.mu.Lock()
	connected, shut := d.remote == to, d.gone || hungUp(d.end, unix.POLLRDHUP)
	s.mu.Unlock()
	switch {
	case to.Port() == 0:
		return 0, unix.EINVAL
	case refused != nil && !errors.Is(refused, unix.ECONNREFUSED):
		return 0, refused
	// As with Linux, a socket shut down for sending has its sends fail.
	case shut:
		return 0, unix.EPIPE
	}
	payload := make([]byte, room(buffers))
	if err := c.transfer(unix.ProcessVMReadv, buffers, payload); err != nil {
		return 0, err
	}
	if !c.valid() {
		return 0, errDone
	}
	if refused == nil {
		return int64(len(payload)), s.send(d, to, payload)
	}
	// As with Linux, a datagram that is refused is sent all the same, and only the socket connected to where it went hears of it.
	if connected {
		refuse(d)
	}
	return int64(len(payload)), nil
}

func room(buffers []unix.RemoteIovec) (size int) {
	for _, buffer := range buffers {
		size += buffer.Len
	}
	return size
}

// receiveOne receives into the message at an address in the caller's memory.
func (c *call) receiveOne(fd int, d *datagram, at uint64, flags int) (int64, error) {
	m, buffers, _, err := c.msghdr(at, maxDatagram)
	if err != nil {
		return 0, err
	}
	size, truncated, from, err := c.receive(fd, d, flags, buffers)
	if err != nil {
		return 0, err
	}
	m.controlSize, m.flags = 0, int32(flags&unix.MSG_CMSG_CLOEXEC)
	if truncated {
		m.flags |= unix.MSG_TRUNC
	}
	if err := c.write(at+uint64(unsafe.Offsetof(m.controlSize)), bytesOf(&m)[unsafe.Offsetof(m.controlSize):]); err != nil || m.name == 0 {
		return size, err
	}
	return size, c.putAddress(from, m.name, at+uint64(unsafe.Offsetof(m.nameSize)))
}

func (c *call) receive(fd int, d *datagram, flags int, buffers []unix.RemoteIovec) (result int64, truncated bool, from netip.AddrPort, err error) {
	// No error of the network is kept for a socket to read.
	if flags&unix.MSG_ERRQUEUE != 0 {
		return 0, false, from, unix.EAGAIN
	}
	wait := blocking(fd) && flags&unix.MSG_DONTWAIT == 0
	if wait && !c.wait {
		return 0, false, from, errWait
	}
	payload, control := make([]byte, room(buffers)), make([]byte, controlRoom)
	var size, controlSize int
	for {
		if wait {
			err = c.ready(fd)
		} else if !c.valid() {
			err = errDone
		}
		if err != nil {
			return 0, false, from, err
		}
		// With MSG_TRUNC the size is that of the whole datagram, whatever part of it fits.
		size, controlSize, _, _, err = unix.Recvmsg(fd, payload, control, unix.MSG_DONTWAIT|unix.MSG_TRUNC|unix.MSG_CMSG_CLOEXEC|flags&unix.MSG_PEEK)
		if err != unix.EAGAIN || !wait {
			break
		}
	}
	if err != nil {
		return 0, false, from, err
	}
	c.s.mu.Lock()
	from = d.remote
	c.s.mu.Unlock()
	var refused bool
	messages, _ := unix.ParseSocketControlMessage(control[:controlSize])
	for _, message := range messages {
		sources, _ := unix.ParseUnixRights(&message)
		for _, source := range sources {
			header := make([]byte, sourceSize)
			switch n, _ := unix.Pread(source, header, 0); n {
			case len(header):
				from = unpack(header)
			case 0:
				refused = true
			}
			unix.Close(source)
		}
	}
	if refused {
		return 0, false, from, unix.ECONNREFUSED
	}
	payload = payload[:min(size, len(payload))]
	rest := len(payload)
	for i := range buffers {
		buffers[i].Len = min(buffers[i].Len, rest)
		rest -= buffers[i].Len
	}
	if !c.valid() {
		return 0, false, from, errDone
	}
	if err := c.transfer(unix.ProcessVMWritev, buffers, payload); err != nil {
		return 0, false, from, err
	}
	if flags&unix.MSG_TRUNC == 0 {
		return int64(len(payload)), size > len(payload), from, nil
	}
	return int64(size), size > len(payload), from, nil
}

// sendOrDrop sends one message, with any control data, unless the socket is full, as a full UDP path would drop it.
func sendOrDrop(conn syscall.Conn, message, control []byte) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var header unix.Msghdr
	var buffer unix.Iovec
	if len(message) > 0 {
		buffer.Base = &message[0]
		buffer.SetLen(len(message))
	}
	header.Iov = &buffer
	header.SetIovlen(1)
	if len(control) > 0 {
		header.Control = &control[0]
		header.SetControllen(len(control))
	}
	raw.Write(func(fd uintptr) bool {
		// unix.Sendmsg would add a byte to an empty datagram that carries a descriptor.
		unix.Syscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&header)), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		return true
	})
}
