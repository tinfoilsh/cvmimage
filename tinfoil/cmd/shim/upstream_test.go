package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"tinfoil/internal/containernet"
)

// loopback gives a portal whose listener socket carries each connection to a TCP address, as a container's listener would.
func loopback(t *testing.T, address string) portal {
	t.Helper()
	// A test's own temporary directory can be too long a path for a socket.
	dir, err := os.MkdirTemp("", "portal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Mkdir(filepath.Join(dir, containernet.ListenersDir), 0o700); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", containernet.ListenerPath(dir, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				upstream, err := net.Dial("tcp", address)
				if err != nil {
					conn.Close()
					return
				}
				containernet.Splice(conn, upstream)
			}()
		}
	}()
	return portal{address: dir, port: 1}
}
