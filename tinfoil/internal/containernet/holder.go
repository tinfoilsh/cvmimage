package containernet

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
)

const (
	// HolderMount is where a holder sees NotifyDir, ListenersDir and LoopbackDir of its directory under boot.NetnsDir.
	HolderMount = "/run/tinfoil-netns"
	// PeersMount holds one directory per peer, named by the peer's address: that peer's ListenersDir.
	PeersMount = "/run/tinfoil-peers"
	// EgressMount is where a holder with egress sees its directory under boot.EgressDir.
	EgressMount = "/run/tinfoil-egress"

	// NotifySocket, in NotifyDir, is where the runtime hands a holder its container's seccomp notification descriptors.
	NotifyDir    = "notify"
	NotifySocket = NotifyDir + "/notify.sock"
	// ListenersDir holds a socket per TCP port the container listens on beyond loopback, named by the port.
	ListenersDir = "tcp"
	// LoopbackDir holds a socket per TCP port the container listens on at a loopback address only.
	LoopbackDir = "loopback"
	// DatagramName starts the name of the socket that either directory holds per bound UDP port; DatagramHeader bytes, the source, precede each datagram to it.
	DatagramName = "udp"

	// StreamSocket takes a container's outbound streams. Its holder asks with the line "tcp ADDRESS:PORT"; the relay answers one byte, StreamConnected or the errno the container's connect returns, and after StreamConnected is passed the descriptor of the stream's container end.
	StreamSocket    = "stream.sock"
	StreamRequest   = "tcp"
	StreamConnected = 0
	// DatagramSocket takes a connection per container UDP socket; DatagramHeader bytes, the remote IPv4 address and big-endian port, precede each datagram.
	DatagramSocket = "datagram.sock"
	DatagramHeader = 6
	// MaxDatagram is the largest payload a UDP datagram carries over IPv4.
	MaxDatagram = 65507

	// ClientName starts the abstract name a container's connecting socket is bound to; its source address and port follow.
	ClientName = "tinfoil/"

	// WrapCommand is the tinfoil-netns subcommand that runs a CVM service with boot.EgressProxyAddress leading to boot.EgressPullSocket.
	WrapCommand = "wrap"
	// JoinCommand is the tinfoil-netns subcommand that runs a command Docker gives no seccomp profile, served by the holder whose NotifyDir it sees.
	JoinCommand = "join"

	listenerRetry = 10 * time.Millisecond
)

func HolderDir(container string) string {
	return filepath.Join(boot.NetnsDir, container)
}

func EgressDir(container string) string {
	return filepath.Join(boot.EgressDir, "containers", container)
}

func ListenerPath(dir string, port int) string {
	return filepath.Join(dir, ListenersDir, strconv.Itoa(port))
}

// DialListener connects to the socket a container listens on at port. The holder owns dir, so a symbolic link in its place is refused.
func DialListener(ctx context.Context, dir string, port int) (net.Conn, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, ListenerPath(dir, port), &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var dialer net.Dialer
	// A full listener refuses at once where TCP would wait, so the wait is here.
	for {
		conn, err := dialer.DialContext(ctx, "unix", "/proc/self/fd/"+strconv.Itoa(fd))
		if !errors.Is(err, unix.EAGAIN) {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(listenerRetry):
		}
	}
}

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

// ReceiveDescriptor takes the one descriptor sent over conn, and closes conn.
func ReceiveDescriptor(conn *net.UnixConn) (int, error) {
	defer conn.Close()
	control := make([]byte, unix.CmsgSpace(unix.SizeofInt))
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
