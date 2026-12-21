package inet

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// A datagram is a UDP socket: the caller holds one end of a pair, the supervisor the other and the addresses.
type datagram struct {
	local, remote netip.AddrPort
	app           *os.File
	relay         *net.UnixConn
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
	cookie, _ := unix.GetsockoptUint64(pair[0], unix.SOL_SOCKET, unix.SO_COOKIE)
	d := &datagram{app: os.NewFile(uintptr(pair[1]), "datagram")}
	s.mu.Lock()
	s.datagrams[cookie] = d
	s.mu.Unlock()
	err = c.install(pair[0], flags)
	// Without a caller to hold the other end, this ends at once and forgets the socket.
	go s.copyOut(cookie, d, pair[1])
	if err != nil {
		return 0, err
	}
	return 0, errDone
}

func (s *Supervisor) copyOut(cookie uint64, d *datagram, fd int) {
	// One byte more than a datagram holds tells a longer send, which is dropped, from the longest.
	message := make([]byte, containernet.DatagramHeader+maxDatagram+1)
	for {
		n, err := d.app.Read(message[containernet.DatagramHeader:])
		// An empty datagram reads as the end of the file does.
		if err != nil && (err != io.EOF || hungUp(fd)) {
			break
		}
		s.mu.Lock()
		remote := d.remote
		s.mu.Unlock()
		switch {
		case !remote.IsValid() || n > maxDatagram:
		case s.refused(remote.Addr()) != nil:
			// As an ICMP error would, the refusal reaches the caller's next receive: an empty datagram with an empty file.
			if mark, err := unix.MemfdCreate("", unix.MFD_CLOEXEC); err == nil {
				containernet.SendOrDrop(d.app, nil, unix.UnixRights(mark))
				unix.Close(mark)
			}
		default:
			s.send(d, remote, message[:containernet.DatagramHeader+n])
		}
	}
	s.mu.Lock()
	delete(s.datagrams, cookie)
	relay := d.relay
	s.mu.Unlock()
	d.app.Close()
	if relay != nil {
		relay.Close()
	}
}

func (s *Supervisor) copyIn(d *datagram, relay *net.UnixConn) {
	message := make([]byte, containernet.DatagramHeader+maxDatagram)
	for {
		n, err := relay.Read(message)
		if err != nil {
			break
		}
		if n < containernet.DatagramHeader {
			continue
		}
		header, payload := message[:containernet.DatagramHeader], message[containernet.DatagramHeader:n]
		s.mu.Lock()
		remote := d.remote
		s.mu.Unlock()
		if remote.IsValid() {
			if unpack(header) == remote {
				containernet.SendOrDrop(d.app, payload, nil)
			}
			continue
		}
		// The source travels as a descriptor of a file that holds it: a read without room for one loses it, recvfrom and recvmsg read it back.
		if source, err := unix.MemfdCreate("", unix.MFD_CLOEXEC); err == nil {
			unix.Pwrite(source, header, 0)
			containernet.SendOrDrop(d.app, payload, unix.UnixRights(source))
			unix.Close(source)
		}
	}
	s.mu.Lock()
	if d.relay == relay {
		d.relay = nil
	}
	s.mu.Unlock()
	relay.Close()
}

func (s *Supervisor) send(d *datagram, to netip.AddrPort, message []byte) error {
	s.mu.Lock()
	s.autobind(d)
	relay := d.relay
	if relay == nil && s.Egress != "" {
		address := &net.UnixAddr{Name: filepath.Join(s.Egress, containernet.DatagramSocket), Net: "unixpacket"}
		if conn, err := net.DialUnix(address.Net, nil, address); err == nil {
			relay, d.relay = conn, conn
			go s.copyIn(d, conn)
		}
	}
	s.mu.Unlock()
	if relay == nil {
		return unix.ENETUNREACH
	}
	copy(message, pack(to))
	containernet.SendOrDrop(relay, message, nil)
	return nil
}

func pack(address netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(address.Addr().AsSlice(), address.Port())
}

func unpack(header []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(header)), binary.BigEndian.Uint16(header[net.IPv4len:]))
}

func (s *Supervisor) autobind(d *datagram) {
	if !d.local.IsValid() {
		d.local = netip.AddrPortFrom(s.Address, s.ephemeral())
	}
}

// Containers have no UDP between them, nor on loopback.
func (s *Supervisor) refused(to netip.Addr) error {
	switch {
	case to.IsLoopback() || to.IsUnspecified() || internal.Contains(to):
		return unix.ECONNREFUSED
	case s.Egress == "":
		return unix.ENETUNREACH
	}
	return nil
}

func (s *Supervisor) associate(fd int, to netip.AddrPort) (ours bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.datagram(fd)
	if d == nil {
		return false, nil
	}
	if to.IsValid() {
		// As on Linux, connecting needs only a route: a destination that refuses datagrams does so when one is sent.
		if err := s.refused(to.Addr()); err == unix.ENETUNREACH {
			return true, err
		}
		s.autobind(d)
	}
	d.remote = to
	return true, nil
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
	switch c.number {
	case unix.SYS_SENDTO:
		family, to := c.address(c.args[4], c.args[5])
		switch {
		case family != unix.AF_INET:
			return 0, errProceed
		case c.args[2] > maxDatagram:
			return 0, unix.EMSGSIZE
		}
		return c.forward(d, to, []unix.RemoteIovec{{Base: uintptr(c.args[1]), Len: int(c.args[2])}})
	case unix.SYS_SENDMSG:
		return c.sendOne(d, c.args[1])
	case unix.SYS_SENDMMSG:
		return c.batch(func(at uint64, _ int) (int64, error) { return c.sendOne(d, at) })
	case unix.SYS_RECVFROM:
		buffers := []unix.RemoteIovec{{Base: uintptr(c.args[1]), Len: int(min(c.args[2], maxDatagram))}}
		size, _, from, err := c.receive(fd, d, int(int32(c.args[3])), buffers)
		if err != nil {
			return 0, err
		}
		return size, c.putAddress(from, c.args[4], c.args[5])
	case unix.SYS_RECVMSG:
		return c.receiveOne(fd, d, c.args[1], int(int32(c.args[2])))
	}
	return c.batch(func(at uint64, flags int) (int64, error) {
		return c.receiveOne(fd, d, at, flags|int(int32(c.args[3])))
	})
}

// sendOne sends the message at an address in the caller's memory, to the socket's own destination when it names none.
func (c *call) sendOne(d *datagram, at uint64) (int64, error) {
	m, buffers, more, err := c.msghdr(at, maxDatagram)
	if err != nil {
		return 0, err
	}
	named := m.name != 0 && m.nameSize != 0
	family, to := c.address(m.name, uint64(m.nameSize))
	if !named {
		c.s.mu.Lock()
		to = d.remote
		c.s.mu.Unlock()
	}
	switch {
	case !named && !to.IsValid():
		return 0, unix.EDESTADDRREQ
	case named && family != unix.AF_INET:
		return 0, unix.EAFNOSUPPORT
	case more:
		return 0, unix.EMSGSIZE
	}
	return c.forward(d, to, buffers)
}

// batch runs one on each message of the caller's vector, the first as the call asks and the rest without waiting, stores each result as that message's length, and gives how many succeeded.
func (c *call) batch(one func(at uint64, flags int) (int64, error)) (int64, error) {
	var done uint64
	for flags := 0; done < min(uint64(uint32(c.args[2])), maxVectors); done, flags = done+1, unix.MSG_DONTWAIT {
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
	if err := c.s.refused(to.Addr()); err != nil {
		return 0, err
	}
	message := make([]byte, containernet.DatagramHeader+room(buffers))
	if err := c.transfer(unix.ProcessVMReadv, buffers, message[containernet.DatagramHeader:]); err != nil {
		return 0, err
	}
	if !c.valid() {
		return 0, errDone
	}
	return int64(room(buffers)), c.s.send(d, to, message)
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
	switch {
	case err != nil:
		return 0, err
	case flags&unix.MSG_ERRQUEUE != 0:
		return 0, unix.EAGAIN
	}
	size, truncated, from, err := c.receive(fd, d, flags, buffers)
	if err != nil {
		return 0, err
	}
	m.controlSize, m.flags = 0, 0
	if truncated {
		m.flags = unix.MSG_TRUNC
	}
	if err := c.write(at+uint64(unsafe.Offsetof(m.controlSize)), bytesOf(&m)[unsafe.Offsetof(m.controlSize):]); err != nil || m.name == 0 {
		return size, err
	}
	return size, c.putAddress(from, m.name, at+uint64(unsafe.Offsetof(m.nameSize)))
}

func (c *call) receive(fd int, d *datagram, flags int, buffers []unix.RemoteIovec) (result int64, truncated bool, from netip.AddrPort, err error) {
	wait := blocking(fd) && flags&unix.MSG_DONTWAIT == 0
	if wait && !c.wait {
		return 0, false, from, errWait
	}
	payload, control := make([]byte, room(buffers)), make([]byte, unix.CmsgSpace(unix.SizeofInt))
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
			header := make([]byte, containernet.DatagramHeader)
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
	if err := c.transfer(unix.ProcessVMWritev, buffers, payload); err != nil {
		return 0, false, from, err
	}
	if flags&unix.MSG_TRUNC == 0 {
		return int64(len(payload)), size > len(payload), from, nil
	}
	return int64(size), size > len(payload), from, nil
}
