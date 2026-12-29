package main

import (
	"net"
	"os"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
)

const localAttestationSocketMode = 0o666

func newLocalAttestationSocket(path string) (*os.File, error) {
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	if err := os.Chmod(path, localAttestationSocketMode); err != nil {
		return nil, err
	}
	file, err := listener.File()
	if err != nil {
		return nil, err
	}
	// PID 1 retains the listener across shim restarts without granting the shim
	// permission to create Unix sockets to other host services.
	listener.SetUnlinkOnClose(false)
	return file, nil
}

// newShimListener listens on a vsock port for the clients the host forwards to the shim.
func newShimListener(port uint32) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "shim-listener")
	boot.WidenVsockWindow(file)
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		file.Close()
		return nil, err
	}
	if err := unix.Listen(fd, unix.SOMAXCONN); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}
