package containernet

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strconv"
	"time"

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

	// StreamSocket takes a container's outbound streams: the line "tcp ADDRESS:PORT", then the stream's bytes.
	StreamSocket  = "stream.sock"
	StreamRequest = "tcp"
	// DatagramSocket takes a connection per container UDP socket; DatagramHeader bytes, the remote IPv4 address and big-endian port, precede each datagram.
	DatagramSocket = "datagram.sock"
	DatagramHeader = 6

	// ClientName starts the abstract name a container's connecting socket is bound to; its source address and port follow.
	ClientName = "tinfoil/"

	// WrapCommand is the tinfoil-netns subcommand that runs a CVM service with boot.EgressProxyAddress leading to boot.EgressPullSocket.
	WrapCommand = "wrap"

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
