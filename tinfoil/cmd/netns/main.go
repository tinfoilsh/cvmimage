// Command tinfoil-netns gives a container, or a command it wraps, the AF_INET socket calls its kernel lacks.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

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
	fdSize   = 4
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
	case len(args) >= 3 && args[0] == "hold":
		return hold(args[1], args[2], args[3:])
	case len(args) >= 2 && args[0] == containernet.WrapCommand:
		return wrap(args[1:])
	case len(args) == 1 && args[0] == serveCommand:
		return serve()
	default:
		return fmt.Errorf("usage: hold ADDRESS PORTAL [GID=PEERADDRESS...] | wrap COMMAND [ARG...]")
	}
}

func hold(address, portal string, peers []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	path := filepath.Join(containernet.HolderMount, containernet.NotifySocket)
	os.Remove(path)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	// The holder is the first process of its PID namespace: the kernel reaps the orphans it inherits when SIGCHLD is ignored.
	signal.Ignore(syscall.SIGCHLD)
	config := inet.Config{Dir: containernet.HolderMount, Groups: map[uint32]netip.Addr{}}
	if config.Address, err = netip.ParseAddr(address); err != nil {
		return err
	}
	if config.Portal, err = netip.ParseAddr(portal); err != nil {
		return err
	}
	for _, peer := range peers {
		group, address, _ := strings.Cut(peer, "=")
		gid, err := strconv.ParseUint(group, 10, 32)
		if err != nil {
			return err
		}
		if config.Groups[uint32(gid)], err = netip.ParseAddr(address); err != nil {
			return err
		}
	}
	for mount, dir := range map[string]*string{containernet.PeersMount: &config.Peers, containernet.EgressMount: &config.Egress} {
		if _, err := os.Stat(mount); err == nil {
			*dir = mount
		}
	}
	supervisor := inet.New(config)
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go func() {
				notifications, err := receive(conn)
				if err != nil {
					log.Printf("tinfoil-netns: %v", err)
					return
				}
				supervisor.Serve(notifications)
			}()
		}
	}()
	<-ctx.Done()
	return nil
}

func receive(conn *net.UnixConn) (int, error) {
	defer conn.Close()
	control := make([]byte, unix.CmsgSpace(fdSize))
	_, n, _, _, err := conn.ReadMsgUnix(make([]byte, 1), control)
	if err != nil {
		return -1, err
	}
	messages, err := unix.ParseSocketControlMessage(control[:n])
	if err != nil {
		return -1, err
	}
	for _, message := range messages {
		if fds, err := unix.ParseUnixRights(&message); err == nil && len(fds) > 0 {
			return fds[0], nil
		}
	}
	return -1, errors.New("no descriptor received")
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
	// The filter belongs to the thread that installs it, and stays with what that thread executes.
	runtime.LockOSThread()
	listener, err := inet.Filter()
	if err != nil {
		return err
	}
	if err := unix.Sendmsg(pair[0], []byte{0}, unix.UnixRights(listener), nil, 0); err != nil {
		return err
	}
	return syscall.Exec(command[0], command, os.Environ())
}

func serve() error {
	// The service's shutdown signal reaches its whole process group, and the service still makes calls while it stops.
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT)
	conn, err := net.FileConn(os.NewFile(helperFD, "helper"))
	if err != nil {
		return err
	}
	listener, err := receive(conn.(*net.UnixConn))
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
