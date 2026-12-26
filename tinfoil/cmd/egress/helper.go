package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
)

const (
	hookCommand   = "hook"
	helperCommand = "helper"
	// hookPipe is the descriptor a helper starts with for telling its hook how it fared.
	hookPipe = 3
	// gatewaysBound is what the relay asks a helper for, in place of a socket type, once it has bound the namespace's gateways; helperBound is what the helper tells its hook then.
	gatewaysBound = 0
	helperBound   = "bound"
	// gatewaysFailed is what the relay asks for when it could not bind them: the helper tells its hook so and ends, and the container does not start.
	gatewaysFailed = 0xff
	// gatewayKept, with a socket type, asks for the namespace's gateway of that type: one socket, the same for every relay, so that what waits on it outlasts the relay that bound it.
	gatewayKept = 0x80
	// unprivileged is the user and group a helper becomes once it listens: nobody.
	unprivileged = 65534
)

// hook is a container's createRuntime hook, run outside the container before its first process. It leaves a helper in the container's network namespace and returns once the relay has bound the namespace's gateways.
func hook() error {
	var state struct {
		Pid    int
		Bundle string
	}
	if err := json.NewDecoder(os.Stdin).Decode(&state); err != nil {
		return err
	}
	config, err := os.ReadFile(filepath.Join(state.Bundle, "config.json"))
	if err != nil {
		return err
	}
	var spec struct {
		Linux struct{ Sysctl map[string]string }
	}
	if err := json.Unmarshal(config, &spec); err != nil {
		return err
	}
	namespace, err := os.Open(fmt.Sprintf("/proc/%d/ns/net", state.Pid))
	if err != nil {
		return err
	}
	// A process started from a thread is in the network namespace that thread entered, and gains no privilege by what it runs if the thread could not.
	runtime.LockOSThread()
	if err := cmp.Or(unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNET), unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)); err != nil {
		return err
	}
	outcome, telling, err := os.Pipe()
	if err != nil {
		return err
	}
	helper := exec.Command(boot.EgressBinary, helperCommand, spec.Linux.Sysctl[containernet.AddressSysctl], strconv.Itoa(state.Pid))
	helper.Dir = "/"
	helper.ExtraFiles = []*os.File{telling}
	helper.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := helper.Start(); err != nil {
		return err
	}
	telling.Close()
	if told, _ := io.ReadAll(outcome); string(told) != helperBound {
		return fmt.Errorf("the relay does not hold the container's gateways: %s", told)
	}
	return nil
}

// helper runs in a container's network namespace and in nothing else of the container. It hands the relay unbound af_unix sockets made there, which is all it does, until the container's first process is gone.
func helper() (err error) {
	hook := os.NewFile(hookPipe, hookCommand)
	defer func() {
		if err != nil {
			fmt.Fprint(hook, err)
		}
	}()
	address, err := netip.ParseAddr(os.Args[2])
	if err != nil {
		return err
	}
	container, err := strconv.Atoi(os.Args[3])
	if err != nil {
		return err
	}
	if err := os.WriteFile("/proc/sys/"+containernet.DatagramQueueSysctl, []byte(containernet.DatagramQueue), 0); err != nil {
		return err
	}
	running, err := unix.PidfdOpen(container, 0)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(boot.EgressNamespaceDir, egressDirMode); err != nil {
		return err
	}
	relays, err := listenUnix("unix", filepath.Join(boot.EgressNamespaceDir, address.String()))
	if err != nil {
		return err
	}
	// A relay that is not listening yet looks for helpers once it is, so one finds the other.
	if arrival, err := net.Dial("unix", boot.EgressNamespaceSocket); err == nil {
		raw := address.As4()
		arrival.Write(raw[:])
		arrival.Close()
	}
	if err := cmp.Or(syscall.Setgroups(nil), syscall.Setgid(unprivileged), syscall.Setuid(unprivileged)); err != nil {
		return err
	}
	// A kernel that gave this process a gateway's name would give it to the container's.
	probe, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	taken := unix.Bind(probe, &unix.SockaddrUnix{Name: containernet.GatewayName})
	unix.Close(probe)
	if !errors.Is(taken, unix.EACCES) {
		return fmt.Errorf("the kernel does not keep a gateway's name from the container: %v", taken)
	}
	go func() {
		ended := []unix.PollFd{{Fd: int32(running), Events: unix.POLLIN}}
		for {
			if _, err := unix.Poll(ended, -1); err != unix.EINTR {
				os.Exit(0)
			}
		}
	}()
	accept(relays, func(conn net.Conn) { hand(conn.(*net.UnixConn), hook) })
	return nil
}

// gateways are the sockets a helper has handed out as gateways, by what was asked.
var gateways sync.Map

// hand gives the relay a socket of each type it asks for, and tells the hook once the relay has bound the gateways.
func hand(relay *net.UnixConn, hook *os.File) {
	defer relay.Close()
	asked := make([]byte, 1)
	for {
		if _, err := io.ReadFull(relay, asked); err != nil {
			return
		}
		if asked[0] == gatewaysBound {
			hook.WriteString(helperBound)
			hook.Close()
			continue
		}
		if asked[0] == gatewaysFailed {
			hook.WriteString("it could not bind them")
			os.Exit(1)
		}
		fd, err := unix.Socket(unix.AF_UNIX, int(asked[0]&^gatewayKept)|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			return
		}
		kept := asked[0]&gatewayKept != 0
		if kept {
			if first, made := gateways.LoadOrStore(asked[0], fd); made {
				unix.Close(fd)
				fd = first.(int)
			}
		}
		_, _, err = relay.WriteMsgUnix(asked, unix.UnixRights(fd), nil)
		if !kept {
			unix.Close(fd)
		}
		if err != nil {
			return
		}
	}
}
