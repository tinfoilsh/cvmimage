// Package egress dials through the relay, the CVM's only way out.
package egress

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"tinfoil/internal/boot"
)

// Dial connects to address through the relay. The host resolves its name.
func Dial(ctx context.Context, _, address string) (net.Conn, error) {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", boot.EgressSocket)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
		defer conn.SetDeadline(time.Time{})
	}
	request := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: http.Header{}}
	if err := request.Write(conn); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, request)
	if err != nil {
		conn.Close()
		return nil, err
	}
	response.Body.Close()
	// The relay sends nothing more until the caller does, so the reader holds no bytes of the connection.
	if response.StatusCode != http.StatusOK || reader.Buffered() > 0 {
		conn.Close()
		return nil, fmt.Errorf("relay refused %s: %s", address, response.Status)
	}
	return conn, nil
}

// Install sends the process's default HTTP transport, and every transport cloned from it, through the relay.
func Install() {
	transport := http.DefaultTransport.(*http.Transport)
	transport.Proxy = nil
	transport.DialContext = Dial
}
