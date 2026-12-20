package main

import (
	"context"
	"net"
	"net/http"
	"time"

	"tinfoil/internal/containernet"
)

const upstreamDialTimeout = 30 * time.Second

// portal is where the shim dials one port of a container: the socket its holder serves.
type portal struct {
	network string
	address string
}

func portalTo(container string, port int) portal {
	return portal{network: "unix", address: containernet.PortalPath(containernet.HolderDir(container), port)}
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
	return dialer.DialContext(ctx, p.network, p.address)
}
