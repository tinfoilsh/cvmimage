// Package inetshim gives processes the AF_INET socket calls on a kernel built without them, over sockets of another family.
package inetshim

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	ephemeralFirst = 32768
	ephemeralCount = 28232
	receivers      = 2
	// freshLimit is how many sockets that may have no name yet the supervisor knows as its own.
	freshLimit = 1 << 14
	// controlRoom is room for the descriptor of a datagram's source, beside whatever else the caller has its socket attach to what it receives.
	controlRoom = 256
	// slice is how long a waiting call goes without checking that its caller is still in it, and glance how long until its caller is known to be patient.
	slice      = 100 * time.Millisecond
	glance     = 10 * time.Millisecond
	stashLimit = 5 * time.Second
	// maxDatagram is the largest payload a UDP datagram carries over IPv4.
	maxDatagram = 65507
	maxOption   = 1024
)

var (
	errProceed = errors.New("the call is the kernel's")
	errWait    = errors.New("the call has to wait")
	errDone    = errors.New("the call needs no answer")
)

// A Network places a program's IPv4 addresses on sockets of another family. Its errors are those of the calls it stands for, EADDRINUSE among them for an address that is taken. Any of its methods may run again for a call that a signal cut short, and all but Connect are to return at once: the supervisor answers few calls or none until they do.
type Network interface {
	// Socket opens the socket that stands for a TCP socket.
	Socket() (int, error)
	// Bind binds fd, a socket of the network's own that has the caller's O_NONBLOCK, to local, whose port is not 0.
	Bind(fd int, local netip.AddrPort) error
	// Connect connects such a socket to remote, and may wait for as long as waiting says that the caller does.
	Connect(fd int, remote netip.AddrPort, waiting func() bool) error
	// Addresses gives the addresses of one of the network's sockets, each invalid until the socket has it; ok is false for any other descriptor.
	Addresses(fd int) (local, remote netip.AddrPort, ok bool)
	// Refused says why no datagram reaches an address: ECONNREFUSED where one is answered so, ENETUNREACH without a route.
	Refused(to netip.Addr) error
	// Datagrams opens what carries the datagrams of a UDP socket that binds to local. After any failure but EADDRINUSE the socket is bound all the same, and has no route.
	Datagrams(local netip.AddrPort) (Conn, error)
}

// A Conn carries the datagrams of one UDP socket, as a *net.UDPConn does, and like it compares with ==. Close ends a read, and may run twice or beside a write.
type Conn interface {
	ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error)
	// WriteToUDPAddrPort drops a datagram that would have it wait, and fails with ECONNREFUSED for one that it knows nothing takes.
	WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error)
	Close() error
}

// Supervisor answers the socket calls that seccomp filters notify it of.
type Supervisor struct {
	network Network
	address netip.Addr
	port    atomic.Uint32

	// mu guards the fields below, and every datagram's addresses and conn.
	mu        sync.Mutex
	datagrams map[uint64]*datagram
	stash     []stashed
	turns     map[uint64]*turn
	// fresh holds the last sockets made to stand for TCP ones, which their network knows nothing of until they have a name, and known what is in it.
	fresh [freshLimit]uint64
	next  int
	known map[uint64]struct{}
	// owed holds, for each thread whose last call was a bind or a connect that did what it asks, that call: a signal may have kept its answer from the thread, which then makes it again.
	owed map[uint32]repeat
}

// A repeat is a call as its caller made it.
type repeat struct {
	number int32
	args   [3]uint64
}

type turn struct {
	held  chan struct{}
	calls int
}

// New gives a supervisor of programs whose own address, beside the loopback ones, is address; they have no other when it is not valid.
func New(address netip.Addr, network Network) *Supervisor {
	if !address.IsValid() {
		address = netip.IPv4Unspecified()
	}
	s := &Supervisor{network: network, address: address, datagrams: map[uint64]*datagram{}, turns: map[uint64]*turn{}, known: map[uint64]struct{}{}, owed: map[uint32]repeat{}}
	// As with Linux, no program can tell which port comes first.
	s.port.Store(rand.Uint32())
	return s
}

// Ephemeral gives the next of the ports that sockets get when they ask for none, for a network that has to name one itself.
func (s *Supervisor) Ephemeral() uint16 {
	return uint16(ephemeralFirst + s.port.Add(1)%ephemeralCount)
}

// Serve answers the calls notified on listener until no task uses its filter, then closes it. The filter is to have SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV, as Filter's has: without it a signal takes a caller out of a call that is still being answered, and what the call then stores lands in memory that is no longer its own.
func (s *Supervisor) Serve(listener int) {
	// The flags are the argument itself, not a pointer to them.
	unix.Syscall(unix.SYS_IOCTL, uintptr(listener), unix.SECCOMP_IOCTL_NOTIF_SET_FLAGS, unix.SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP)
	var calls sync.WaitGroup
	for range receivers {
		calls.Go(func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			for {
				c := &call{s: s, listener: listener}
				if _, err := ioctl(listener, unix.SECCOMP_IOCTL_NOTIF_RECV, unsafe.Pointer(&c.notification)); err != nil {
					// ENOENT also says that a signal took the caller out of its call before it was received.
					if err == unix.ENOENT && !hungUp(listener, 0) {
						continue
					}
					return
				}
				value, err := c.handle()
				if err == errWait {
					c.wait = true
					calls.Go(func() { c.reply(c.handle()) })
					continue
				}
				c.reply(value, err)
			}
		})
	}
	calls.Wait()
	unix.Close(listener)
}

// A call's handler may run again: a signal makes the kernel drop the notification and the caller issue the call anew.
type call struct {
	s        *Supervisor
	listener int
	wait     bool
	// patient is for any caller but the first of several threads in a process that handles signals: until that one is answered, another thread may take the signal the kernel has it take, and those that follow.
	patient bool
	notification
}

func (c *call) handle() (int64, error) {
	// Any other call of a thread says that it had the answer of the one before.
	if s := c.s; !c.wait {
		s.mu.Lock()
		if last, owed := s.owed[c.pid]; owed && last != c.made() {
			delete(s.owed, c.pid)
		}
		s.mu.Unlock()
	}
	switch c.number {
	case unix.SYS_SOCKET:
		return c.socket()
	case unix.SYS_BIND:
		return c.bind()
	case unix.SYS_CONNECT:
		return c.connect()
	case unix.SYS_ACCEPT, unix.SYS_ACCEPT4:
		return c.accept()
	case unix.SYS_GETSOCKNAME:
		return c.name(false)
	case unix.SYS_GETPEERNAME:
		return c.name(true)
	case unix.SYS_GETSOCKOPT:
		return c.getsockopt()
	case unix.SYS_SETSOCKOPT:
		return c.setsockopt()
	case unix.SYS_SENDTO, unix.SYS_SENDMSG, unix.SYS_SENDMMSG, unix.SYS_RECVFROM, unix.SYS_RECVMSG, unix.SYS_RECVMMSG:
		return c.carry()
	}
	return 0, errProceed
}

func (c *call) reply(value int64, err error) {
	answer := response{id: c.id, value: value}
	var errno unix.Errno
	switch {
	case err == errDone:
		return
	case err == errProceed:
		answer.flags = unix.SECCOMP_USER_NOTIF_FLAG_CONTINUE
	case errors.As(err, &errno):
		answer.value, answer.errno = 0, -int32(errno)
	case err != nil:
		answer.value, answer.errno = 0, -int32(unix.EIO)
	}
	ioctl(c.listener, unix.SECCOMP_IOCTL_NOTIF_SEND, unsafe.Pointer(&answer))
}

func (c *call) made() repeat {
	return repeat{c.number, [3]uint64(c.args[:3])}
}

// repeated says that the caller made this very call just before and that it then did what it asks. The socket's turn is the caller's.
func (c *call) repeated() bool {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	_, repeated := c.s.owed[c.pid]
	return repeated
}

// did takes down a call that is not to be done twice, for as long as its caller may make it again.
func (c *call) did() {
	s, thread, made := c.s, c.pid, c.made()
	s.mu.Lock()
	s.owed[thread] = made
	s.mu.Unlock()
	time.AfterFunc(stashLimit, func() {
		s.mu.Lock()
		if s.owed[thread] == made {
			delete(s.owed, thread)
		}
		s.mu.Unlock()
	})
}

func (c *call) patience() time.Duration {
	if c.patient {
		return slice
	}
	return glance
}

func (c *call) ready(fd int) error {
	var deadline time.Time
	if limit, err := unix.GetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO); err == nil && limit.Nano() > 0 {
		deadline = time.Now().Add(time.Duration(limit.Nano()))
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		wait := c.patience()
		if !deadline.IsZero() {
			wait = max(0, min(wait, time.Until(deadline)))
		}
		n, _ := unix.Poll(poll, int(wait.Milliseconds()))
		switch {
		case !c.valid():
			return errDone
		case n > 0:
			return nil
		// As with Linux, a signal fails a wait that has a time limit and has any other made again.
		case c.interrupted() && !deadline.IsZero():
			return unix.EINTR
		case c.interrupted():
			return restart
		case !deadline.IsZero() && !time.Now().Before(deadline):
			return unix.EAGAIN
		}
	}
}

// turn makes the call the only one that waits in the kernel on the socket fd duplicates, until the function it returns is called.
func (c *call) turn(fd int) (func(), error) {
	s := c.s
	cookie, _ := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	s.mu.Lock()
	t := s.turns[cookie]
	if t == nil {
		t = &turn{held: make(chan struct{}, 1)}
		s.turns[cookie] = t
	}
	t.calls++
	s.mu.Unlock()
	leave := func() {
		s.mu.Lock()
		if t.calls--; t.calls == 0 {
			delete(s.turns, cookie)
		}
		s.mu.Unlock()
	}
	done := func() {
		<-t.held
		leave()
	}
	if !c.wait {
		select {
		case t.held <- struct{}{}:
			return done, nil
		default:
			leave()
			return nil, errWait
		}
	}
	for {
		select {
		case t.held <- struct{}{}:
			return done, nil
		case <-time.After(c.patience()):
			if !c.valid() {
				leave()
				return nil, errDone
			}
			if c.interrupted() {
				leave()
				return nil, restart
			}
		}
	}
}

func blocking(fd int) bool {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_NONBLOCK == 0
}
