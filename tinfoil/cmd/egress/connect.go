package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"tinfoil/internal/containernet"
)

const (
	connectHeaderTimeout = 10 * time.Second
	acceptRetry          = 100 * time.Millisecond
)

// accept hands each connection to handle until listener closes; a failure such as running out of descriptors is waited out.
func accept(listener net.Listener, handle func(net.Conn)) {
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

// halfCloser is a stream connection, of either kind the CVM's services reach the relay over.
type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// serveConnect relays the CVM's own HTTP CONNECT requests to the targets allowed admits.
func serveConnect(listener net.Listener, allowed func(string) bool) {
	accept(listener, func(conn net.Conn) { handleConnect(conn.(halfCloser), allowed) })
}

func handleConnect(conn halfCloser, allowed func(string) bool) {
	conn.SetReadDeadline(time.Now().Add(connectHeaderTimeout))
	reader := bufio.NewReader(conn)
	request, err := http.ReadRequest(reader)
	if err != nil {
		conn.Close()
		return
	}
	target := request.Host
	status := http.StatusOK
	var upstream net.Conn
	switch {
	case request.Method != http.MethodConnect:
		status = http.StatusMethodNotAllowed
	case !allowed(target):
		log.Printf("refusing CVM connection to %s", target)
		status = http.StatusForbidden
	default:
		ctx, cancel := context.WithTimeout(context.Background(), hostDialTimeout)
		upstream, err = dialHost(ctx, target)
		cancel()
		if err != nil {
			log.Printf("CVM connection to %s: %v", target, err)
			status = http.StatusBadGateway
		}
	}
	fmt.Fprintf(conn, "HTTP/1.1 %d %s\r\n\r\n", status, http.StatusText(status))
	if upstream == nil {
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})
	containernet.Splice(&bufferedConn{halfCloser: conn, reader: reader}, upstream)
}

// bufferedConn reads what the request reader already holds before the rest of the connection.
type bufferedConn struct {
	halfCloser
	reader *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.reader.Read(b)
}
