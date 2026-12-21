// Command tinfoil-netns gives a container, or a command it wraps, the AF_INET socket calls its kernel lacks.
package main

import (
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	inetshim "github.com/tinfoilsh/inet-shim"
	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
	"tinfoil/internal/inet"
)

const (
	selfExecPath = "/proc/self/exe"
	serveCommand = "serve"
	// helperFD is the first of the files a command passes to its child.
	helperFD = 3
)

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:]); err != nil {
		log.Printf("tinfoil-netns: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) == 3 && args[0] == "hold":
		return hold(args[1], args[2])
	case len(args) >= 2 && args[0] == containernet.WrapCommand:
		return wrap(args[1:])
	case len(args) >= 2 && args[0] == containernet.JoinCommand:
		return join(args[1:])
	case len(args) == 1 && args[0] == serveCommand:
		return serve()
	default:
		return fmt.Errorf("usage: hold ADDRESS PORTAL | wrap COMMAND [ARG...] | join COMMAND [ARG...]")
	}
}

func hold(address, portal string) error {
	// The holder is the first process of its PID namespace: no signal from inside may end it, and the kernel reaps the orphans it inherits when SIGCHLD is ignored.
	signal.Ignore()
	path := filepath.Join(containernet.HolderMount, containernet.NotifySocket)
	os.Remove(path)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	config := inet.Config{Dir: containernet.HolderMount}
	if config.Address, err = netip.ParseAddr(address); err != nil {
		return err
	}
	if config.Portal, err = netip.ParseAddr(portal); err != nil {
		return err
	}
	for mount, dir := range map[string]*string{containernet.PeersMount: &config.Peers, containernet.EgressMount: &config.Egress} {
		if _, err := os.Stat(mount); err == nil {
			*dir = mount
		}
	}
	supervisor := inet.New(config)
	for {
		conn, err := listener.AcceptUnix()
		if err != nil {
			return err
		}
		go func() {
			notifications, err := containernet.ReceiveDescriptor(conn)
			if err != nil {
				log.Printf("tinfoil-netns: %v", err)
				return
			}
			supervisor.Serve(notifications)
		}()
	}
}

func wrap(command []string) error {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	helper := exec.Command(selfExecPath, serveCommand)
	helper.Stderr = os.Stderr
	helper.ExtraFiles = []*os.File{os.NewFile(uintptr(pair[1]), "helper")}
	if err := helper.Start(); err != nil {
		return err
	}
	return become(command, pair[0])
}

func join(command []string) error {
	holder, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Connect(holder, &unix.SockaddrUnix{Name: filepath.Join(containernet.HolderMount, containernet.NotifySocket)}); err != nil {
		return err
	}
	return become(command, holder)
}

// become has the caller notified of its socket calls, passes the descriptor that answers them over to, and executes command.
func become(command []string, to int) error {
	path, err := exec.LookPath(command[0])
	if err != nil {
		return err
	}
	// The filter would hold the send that passes its own descriptor on, so a thread that started before it sends.
	started, listeners, passed := make(chan struct{}), make(chan int), make(chan error)
	go func() {
		runtime.LockOSThread()
		close(started)
		passed <- unix.Sendmsg(to, []byte{0}, unix.UnixRights(<-listeners), nil, 0)
	}()
	<-started
	// The filter belongs to the thread that installs it, and stays with what that thread executes.
	runtime.LockOSThread()
	listener, err := inetshim.Filter()
	if err != nil {
		return err
	}
	listeners <- listener
	if err := <-passed; err != nil {
		return err
	}
	return syscall.Exec(path, command, os.Environ())
}

func serve() error {
	// The service's shutdown signal reaches its whole process group, and the service still makes calls while it stops.
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT)
	conn, err := net.FileConn(os.NewFile(helperFD, "helper"))
	if err != nil {
		return err
	}
	listener, err := containernet.ReceiveDescriptor(conn.(*net.UnixConn))
	if err != nil {
		return err
	}
	proxy, err := netip.ParseAddrPort(boot.EgressProxyAddress)
	if err != nil {
		return err
	}
	inet.New(inet.Config{Fixed: map[netip.AddrPort]string{proxy: boot.EgressPullSocket}}).Serve(listener)
	return nil
}
