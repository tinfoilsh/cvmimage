package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/mdlayher/socket"
	"github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
)

const (
	streamRequest  = "tcp"
	datagramTarget = "udp"
	hostStatusOK   = "ok"
	maxStatusLine  = 256
	vsockName      = "vsock"
)

// dialHost asks the host's connect service for a stream to target, a host or IPv4 address and a port.
func dialHost(ctx context.Context, target string) (net.Conn, error) {
	conn, err := vsock.DialContext(ctx, unix.VMADDR_CID_HOST, boot.HostConnectPort, nil)
	if err != nil {
		return nil, err
	}
	boot.WidenVsockWindow(conn)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err := fmt.Fprintf(conn, "%s %s\n", streamRequest, target); err != nil {
		conn.Close()
		return nil, err
	}
	status, err := readLine(conn)
	if err == nil && status != hostStatusOK {
		err = fmt.Errorf("host refused %s: %s", target, status)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// readLine reads up to a newline one byte at a time, so nothing after it is consumed.
func readLine(conn net.Conn) (string, error) {
	var line strings.Builder
	octet := make([]byte, 1)
	for line.Len() < maxStatusLine {
		if _, err := conn.Read(octet); err != nil {
			return "", err
		}
		if octet[0] == '\n' {
			return line.String(), nil
		}
		line.WriteByte(octet[0])
	}
	return "", errors.New("status line too long")
}

// dialDatagrams opens a channel to the host's datagram service for target; each message is then one datagram.
func dialDatagrams(ctx context.Context, target string) (*socket.Conn, error) {
	conn, err := socket.Socket(unix.AF_VSOCK, unix.SOCK_SEQPACKET, 0, vsockName, nil)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Connect(ctx, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: boot.HostDatagramPort}); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write([]byte(datagramTarget + " " + target)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// listenDatagrams accepts the host's datagram channels for an inbound UDP port.
func listenDatagrams(port uint32) (*socket.Conn, error) {
	conn, err := socket.Socket(unix.AF_VSOCK, unix.SOCK_SEQPACKET, 0, vsockName, nil)
	if err != nil {
		return nil, err
	}
	if err := conn.Bind(&unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.Listen(unix.SOMAXCONN); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// sendOrDrop sends one message unless the channel is full, as a full UDP path would drop it.
func sendOrDrop(conn syscall.Conn, message []byte) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	raw.Write(func(fd uintptr) bool {
		unix.Send(int(fd), message, unix.MSG_DONTWAIT)
		return true
	})
}
