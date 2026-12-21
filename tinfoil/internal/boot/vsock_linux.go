package boot

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// VsockBufferSize is a vsock stream's receive window in the CVM; a stream moves about one window per round trip.
const VsockBufferSize = 2 << 20

// WidenVsockWindow lets the host keep VsockBufferSize bytes in flight to conn, or to each stream a listener accepts.
func WidenVsockWindow(conn syscall.Conn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		// The size is clamped to the maximum, so the maximum goes first.
		unix.SetsockoptUint64(int(fd), unix.AF_VSOCK, unix.SO_VM_SOCKETS_BUFFER_MAX_SIZE, VsockBufferSize)
		unix.SetsockoptUint64(int(fd), unix.AF_VSOCK, unix.SO_VM_SOCKETS_BUFFER_SIZE, VsockBufferSize)
	})
}
