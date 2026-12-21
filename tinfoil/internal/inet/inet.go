// Package inet gives processes the AF_INET socket calls on a kernel built without them, over AF_UNIX sockets.
package inet

import (
	"net/netip"
	"os"
	"sync"
	"time"

	inetshim "github.com/tinfoilsh/inet-shim"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

const (
	ephemeralFirst = 32768
	ephemeralCount = 28232
	bindAttempts   = 64
	// slice is how long a waiting call goes without checking that its caller is still in it.
	slice        = 100 * time.Millisecond
	retry        = 10 * time.Millisecond
	connectLimit = 5 * time.Second
)

var (
	loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	internal = netip.MustParsePrefix(containernet.InternalCIDR)
)

type Config struct {
	// Address is the container's own address, and Portal the one the CVM's services reach it from.
	Address, Portal netip.Addr
	// Dir holds containernet.ListenersDir and LoopbackDir, Peers the listeners of each peer under its address, Egress the relay's sockets; empty when absent.
	Dir, Peers, Egress string
	// Fixed gives the Unix socket that serves a destination.
	Fixed map[netip.AddrPort]string
}

// sockets are the AF_UNIX sockets that stand for a container's IPv4 ones: the network of the supervisor that answers its socket calls.
type sockets struct {
	Config
	pid       int32
	ephemeral func() uint16

	// mu guards connections and the replacing of a socket file.
	mu sync.Mutex
	// connections holds, by the listener name it was bound to, each socket that then connected: its name cannot say where to.
	connections map[place]connection
}

func New(config Config) *inetshim.Supervisor {
	s := &sockets{Config: config, pid: int32(os.Getpid()), connections: map[place]connection{}}
	supervisor := inetshim.New(config.Address, s)
	s.ephemeral = supervisor.Ephemeral
	return supervisor
}

func blocking(fd int) bool {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	return err == nil && flags&unix.O_NONBLOCK == 0
}
