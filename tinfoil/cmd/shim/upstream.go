package main

import (
	"context"
	"net"
	"net/http"
	"time"

	"tinfoil/internal/containernet"
)

const upstreamDialTimeout = 30 * time.Second

// portal is where the shim dials one port of a container: the listener at port under address, its holder's directory.
type portal struct {
	network string
	address string
	port    int
}

func portalTo(container string, port int) portal {
	return portal{address: containernet.HolderDir(container), port: port}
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
	if p.network == "" {
		return containernet.DialListener(ctx, p.address, p.port)
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, p.network, p.address)
}
