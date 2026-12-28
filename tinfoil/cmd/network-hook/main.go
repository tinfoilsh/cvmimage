package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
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
	// helperBound tells the hook that the relay accepted both gateways.
	helperBound = "bound"
	// unprivileged is the user and group a helper becomes once it listens: nobody.
	unprivileged = 65534
	// namespaceDirMode keeps the directory of the helpers' sockets to root.
	namespaceDirMode = 0o700
)

func main() {
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == hookCommand:
		err = hook()
	case len(os.Args) == 4 && os.Args[1] == helperCommand:
		err = helper()
	default:
		err = errors.New("expected a container hook or helper invocation")
	}
	if err != nil {
		log.Fatal(err)
	}
}

// hook is a container's createRuntime hook, run outside the container before its first process. It leaves a helper in the container's network namespace and returns once the relay serves the namespace's gateways.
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
	defer namespace.Close()
	if err := unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNET); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	outcome, telling, err := os.Pipe()
	if err != nil {
		return err
	}
	helper := exec.Command(boot.NetworkHookBinary, helperCommand, spec.Linux.Sysctl[containernet.AddressSysctl], strconv.Itoa(state.Pid))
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

// helper runs in a container's network namespace and in nothing else of the container. While it may, it opens the device that makes sockets where the namespace's AF_INET sockets have theirs and binds the two gateways there; it then hands the three to each relay that asks, which is all it does, until the container's first process is gone. The gateways are the same for every relay, so what waits on them outlasts the relay that served them.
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
	if !address.Is4() {
		return errors.New("expected an IPv4 namespace address")
	}
	container, err := strconv.Atoi(os.Args[3])
	if err != nil {
		return err
	}
	// The runtime writes the address too, later: the relay asks the device whose namespace it is for before it serves it, and the kernel takes the same address twice.
	if err := os.WriteFile("/proc/sys/"+strings.ReplaceAll(containernet.AddressSysctl, ".", "/"), []byte(address.String()), 0); err != nil {
		return err
	}
	device, err := unix.Open(boot.InetBrokerDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	streams, err := containernet.Gateway(device, unix.SOCK_STREAM)
	if err != nil {
		return err
	}
	datagrams, err := containernet.Gateway(device, unix.SOCK_DGRAM)
	if err != nil {
		return err
	}
	running, err := unix.PidfdOpen(container, 0)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(boot.EgressNamespaceDir, namespaceDirMode); err != nil {
		return err
	}
	relays, err := containernet.ListenUnix(filepath.Join(boot.EgressNamespaceDir, address.String()))
	if err != nil {
		return err
	}
	// A relay that is not listening yet looks for helpers once it is, so one finds the other.
	if arrival, err := net.Dial("unix", boot.EgressNamespaceSocket); err == nil {
		raw := address.As4()
		arrival.Write(raw[:])
		arrival.Close()
	}
	if err := syscall.Setgroups(nil); err != nil {
		return err
	}
	if err := syscall.Setgid(unprivileged); err != nil {
		return err
	}
	if err := syscall.Setuid(unprivileged); err != nil {
		return err
	}
	// A kernel that let this process find a gateway by its name would let the container's.
	probe, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	found := unix.Connect(probe, &unix.SockaddrUnix{Name: containernet.GatewayName})
	unix.Close(probe)
	if !errors.Is(found, unix.ECONNREFUSED) {
		return fmt.Errorf("the kernel does not keep a gateway from the container's own sockets: %v", found)
	}
	go func() {
		ended := []unix.PollFd{{Fd: int32(running), Events: unix.POLLIN}}
		for {
			if _, err := unix.Poll(ended, -1); err != unix.EINTR {
				os.Exit(0)
			}
		}
	}()
	containernet.Accept(relays, func(conn net.Conn) { hand(conn.(*net.UnixConn), hook, device, streams, datagrams) })
	return nil
}

// told is done once the hook has heard that a relay serves the gateways.
var told sync.Once

// hand sends a relay the device and the gateways, and tells the hook the first time a relay serves them.
func hand(relay *net.UnixConn, hook *os.File, descriptors ...int) {
	defer relay.Close()
	if _, _, err := relay.WriteMsgUnix([]byte{byte(len(descriptors))}, unix.UnixRights(descriptors...), nil); err != nil {
		return
	}
	taken := make([]byte, 1)
	if _, err := io.ReadFull(relay, taken); err == nil && taken[0] == containernet.GatewaysTaken {
		told.Do(func() {
			hook.WriteString(helperBound)
			hook.Close()
		})
	}
}
