package containernet

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// SendOrDrop sends one message, with any control data, unless the socket is full, as a full UDP path would drop it.
func SendOrDrop(conn syscall.Conn, message, control []byte) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	var header unix.Msghdr
	var buffer unix.Iovec
	if len(message) > 0 {
		buffer.Base = &message[0]
		buffer.SetLen(len(message))
	}
	header.Iov = &buffer
	header.SetIovlen(1)
	if len(control) > 0 {
		header.Control = &control[0]
		header.SetControllen(len(control))
	}
	raw.Write(func(fd uintptr) bool {
		// unix.Sendmsg would add a byte to an empty datagram that carries a descriptor.
		unix.Syscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&header)), unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
		return true
	})
}
