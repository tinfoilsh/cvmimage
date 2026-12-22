package main

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"time"

	"tinfoil/internal/runtimeconfig"
)

const upstreamDialTimeout = 30 * time.Second

// portal is where the shim dials one port of a container: port at address, the container's own.
type portal struct {
	address string
	port    int
}

func portalTo(links map[string]runtimeconfig.Link, container string, port int) portal {
	return portal{address: links[container].Address.String(), port: port}
}

func upstreamTransport(upstream portal) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, upstreamDialTimeout)
		defer cancel()
		return upstream.dial(ctx)
	}
	return transport
}

func (p portal) dial(ctx context.Context) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp4", net.JoinHostPort(p.address, strconv.Itoa(p.port)))
}
