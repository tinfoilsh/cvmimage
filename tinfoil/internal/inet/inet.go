// Package inet gives processes the AF_INET socket calls on a kernel built without them, over AF_UNIX sockets.
package inet

import (
	"errors"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

const (
	ephemeralFirst = 32768
	ephemeralCount = 28232
	bindAttempts   = 64
	receivers      = 2
	// slice is how long a waiting call goes without checking that its caller is still in it.
	slice        = 100 * time.Millisecond
	retry        = 10 * time.Millisecond
	stashLimit   = 5 * time.Second
	connectLimit = 5 * time.Second
	maxDatagram  = containernet.MaxDatagram
	maxOption    = 1024
)

var (
	loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	internal = netip.MustParsePrefix(containernet.InternalCIDR)

	errProceed = errors.New("the call is the kernel's")
	errWait    = errors.New("the call has to wait")
	errDone    = errors.New("the call needs no answer")
)

type Config struct {
	// Address is the container's own address, and Portal the one the CVM's services reach it from.
	Address, Portal netip.Addr
	// Dir holds containernet.ListenersDir and LoopbackDir, Peers the listeners of each peer under its address, Egress the relay's sockets; empty when absent.
	Dir, Peers, Egress string
	// Fixed gives the Unix socket that serves a destination.
	Fixed map[netip.AddrPort]string
}

// Supervisor answers the socket calls that seccomp filters notify it of.
type Supervisor struct {
	Config
	pid  int32
	port atomic.Uint32

	// mu guards the fields below, every datagram's addresses and relay, and the replacing of a socket file.
	mu        sync.Mutex
	datagrams map[uint64]*datagram
	stash     []stashed
	turns     map[uint64]*turn
	// connections holds, by the listener name it was bound to, each socket that then connected: its name cannot say where to.
	connections map[place]connection
}

type turn struct {
	held  chan struct{}
	calls int
}

func New(config Config) *Supervisor {
	return &Supervisor{Config: config, pid: int32(os.Getpid()), datagrams: map[uint64]*datagram{}, turns: map[uint64]*turn{}, connections: map[place]connection{}}
}

func (s *Supervisor) ephemeral() uint16 {
	return uint16(ephemeralFirst + s.port.Add(1)%ephemeralCount)
}

// Serve answers the calls notified on listener until no task uses its filter, then closes it.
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
					if err == unix.ENOENT && !hungUp(listener) {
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
	notification
}

func (c *call) handle() (int64, error) {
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

func (c *call) ready(fd int) error {
	var deadline time.Time
	if limit, err := unix.GetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO); err == nil && limit.Nano() > 0 {
		deadline = time.Now().Add(time.Duration(limit.Nano()))
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for {
		wait := slice
		if !deadline.IsZero() {
			wait = max(0, min(wait, time.Until(deadline)))
		}
		n, _ := unix.Poll(poll, int(wait.Milliseconds()))
		switch {
		case !c.valid():
			return errDone
		case n > 0:
			return nil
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
		case <-time.After(slice):
			if !c.valid() {
				leave()
				return nil, errDone
			}
		}
	}
}

func blocking(fd int) bool {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_NONBLOCK == 0
}
