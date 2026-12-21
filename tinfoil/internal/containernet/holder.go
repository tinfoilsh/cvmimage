package containernet

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
)

const (
	// HolderMount is where a holder sees its directory under boot.NetnsDir.
	HolderMount   = "/run/tinfoil-netns"
	controlSocket = "control.sock"
	portalSuffix  = ".sock"
	maxMessage    = 1024
	maxFiles      = 8

	// Requests a holder answers. RequestUDP takes the address to bind and the address to connect.
	RequestNetns = "netns"
	RequestKeep  = "keep"
	RequestRelay = "relay"
	RequestUDP   = "udp"

	ReplyOK = "ok"

	// RegisterPrefix precedes the container name when tinfoil-containers hands the relay that container's sockets.
	RegisterPrefix = "register "
)

func HolderDir(container string) string {
	return filepath.Join(boot.NetnsDir, container)
}

func ControlSocket(dir string) string {
	return filepath.Join(dir, controlSocket)
}

func PortalPath(dir string, port int) string {
	return filepath.Join(dir, strconv.Itoa(port)+portalSuffix)
}

func Send(conn *net.UnixConn, message string, files ...*os.File) error {
	fds := make([]int, len(files))
	for index, file := range files {
		fds[index] = int(file.Fd())
	}
	var rights []byte
	if len(fds) > 0 {
		rights = unix.UnixRights(fds...)
	}
	_, _, err := conn.WriteMsgUnix([]byte(message), rights, nil)
	return err
}

func Receive(conn *net.UnixConn) (string, []*os.File, error) {
	message, oob := make([]byte, maxMessage), make([]byte, unix.CmsgSpace(maxFiles*4))
	n, oobn, _, _, err := conn.ReadMsgUnix(message, oob)
	if err != nil {
		return "", nil, err
	}
	if n == 0 && oobn == 0 {
		return "", nil, errors.New("connection closed")
	}
	controls, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return "", nil, err
	}
	var files []*os.File
	for _, control := range controls {
		fds, err := unix.ParseUnixRights(&control)
		if err != nil {
			return "", nil, err
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "received"))
		}
	}
	return string(message[:n]), files, nil
}

func Ask(dir, request string, files ...*os.File) ([]*os.File, error) {
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: ControlSocket(dir), Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := Send(conn, request, files...); err != nil {
		return nil, err
	}
	reply, received, err := Receive(conn)
	if err == nil && reply != ReplyOK {
		err = fmt.Errorf("holder: %s", reply)
	}
	if err != nil {
		CloseFiles(received)
		return nil, err
	}
	return received, nil
}

func CloseFiles(files []*os.File) {
	for _, file := range files {
		file.Close()
	}
}
