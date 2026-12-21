package main

import (
	"net"
	"syscall"

	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
)

// serveInboundStreams splices each stream the host opens to port to target.
func serveInboundStreams(port uint32, target inboundTarget) error {
	listener, err := vsock.ListenContextID(unix.VMADDR_CID_ANY, port, nil)
	if err != nil {
		return err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			boot.WidenVsockWindow(conn.(syscall.Conn))
			go func() {
				upstream, err := net.Dial(target.network, target.address)
				if err != nil {
					conn.Close()
					return
				}
				containernet.Splice(conn, upstream)
			}()
		}
	}()
	return nil
}
