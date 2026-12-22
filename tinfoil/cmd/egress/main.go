// Command tinfoil-egress is the relay, the only process that opens vsock sockets to the host.
package main

import (
	"context"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"tinfoil/internal/boot"
)

const egressDirMode = 0o700

type relay struct {
	authority *authority
}

func init() {
	log.SetFlags(0)
}

func main() {
	if err := run(); err != nil {
		log.Printf("tinfoil-egress: %v", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	loaded, err := loadPolicy()
	if err != nil {
		return err
	}
	r := &relay{}
	if len(loaded.authenticated) > 0 {
		if r.authority, err = newAuthority(loaded.authenticated); err != nil {
			return err
		}
		if err := r.authority.writeBundle(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(boot.EgressDir, egressDirMode); err != nil {
		return err
	}
	// Whoever finds EgressSocket taking connections may count on the listeners opened before it.
	pulls, err := net.Listen("tcp4", boot.EgressProxyAddress)
	if err != nil {
		return err
	}
	defer pulls.Close()
	go serveConnect(pulls, pullEndpoint)
	for _, n := range loaded.namespaces {
		if err := n.serve(ctx, r); err != nil {
			return err
		}
	}
	cvm, err := listenUnix("unix", boot.EgressSocket)
	if err != nil {
		return err
	}
	defer cvm.Close()
	go serveConnect(cvm, fixedEndpoint)
	challenge := func() (net.Conn, error) { return net.Dial("unix", boot.HTTPChallengeSocket) }
	if err := serveInboundStreams(boot.HTTPChallengePort, challenge); err != nil {
		return err
	}
	for port, target := range loaded.inboundTCP {
		if err := serveInboundStreams(uint32(port), func() (net.Conn, error) { return dialContainer(target) }); err != nil {
			return err
		}
	}
	log.Printf("relaying %d container namespaces and %d inbound TCP ports", len(loaded.namespaces), len(loaded.inboundTCP))
	<-ctx.Done()
	return nil
}

func listenUnix(network, path string) (net.Listener, error) {
	_ = os.Remove(path)
	return net.Listen(network, path)
}
