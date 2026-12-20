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
	policy    *policy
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
	r := &relay{policy: loaded}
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
	cvm, err := listenUnix("unix", boot.EgressSocket)
	if err != nil {
		return err
	}
	defer cvm.Close()
	go serveConnect(cvm, fixedEndpoint)
	pulls, err := net.Listen("tcp4", boot.EgressProxyAddress)
	if err != nil {
		return err
	}
	defer pulls.Close()
	go serveConnect(pulls, pullEndpoint)
	registrations, err := listenUnix("unixpacket", boot.EgressRegisterSocket)
	if err != nil {
		return err
	}
	defer registrations.Close()
	go r.serveRegistrations(registrations.(*net.UnixListener))
	if err := serveInboundStreams(boot.HTTPChallengePort, inboundTarget{network: "unix", address: boot.HTTPChallengeSocket}); err != nil {
		return err
	}
	for port, target := range loaded.inboundTCP {
		if err := serveInboundStreams(uint32(port), target); err != nil {
			return err
		}
	}
	for port, target := range loaded.inboundUDP {
		if err := serveInboundDatagrams(uint32(port), target); err != nil {
			return err
		}
	}
	log.Printf("relaying %d container namespaces, %d inbound TCP and %d inbound UDP ports", len(loaded.namespaces), len(loaded.inboundTCP), len(loaded.inboundUDP))
	<-ctx.Done()
	return nil
}

func listenUnix(network, path string) (net.Listener, error) {
	_ = os.Remove(path)
	return net.Listen(network, path)
}
