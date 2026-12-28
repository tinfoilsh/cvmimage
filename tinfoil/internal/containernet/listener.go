package containernet

import (
	"errors"
	"log"
	"net"
	"os"
	"time"
)

const acceptRetry = 100 * time.Millisecond

// ListenUnix replaces a stale listener in a service directory. The setgid directory assigns the client group.
func ListenUnix(path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0660); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// Accept hands each connection to handle until listener closes; a failure such as running out of descriptors is waited out.
func Accept(listener net.Listener, handle func(net.Conn)) {
	for {
		conn, err := listener.Accept()
		switch {
		case errors.Is(err, net.ErrClosed):
			return
		case err != nil:
			log.Printf("accepting on %s: %v", listener.Addr(), err)
			time.Sleep(acceptRetry)
		default:
			go handle(conn)
		}
	}
}
