// Command tinfoil-egress is the relay, the only process that opens vsock sockets to the host.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
)

const (
	egressDirMode = 0o700
	// descriptorSize is the size of each descriptor a helper sends, and handed how many: the device and the two gateways.
	descriptorSize = 4
	handed         = 3
)

type relay struct {
	authority *authority
	// peers are the containers by address.
	peers map[netip.Addr]*namespace
}

func init() {
	log.SetFlags(0)
}

func main() {
	command := run
	if len(os.Args) > 1 && os.Args[1] == hookCommand {
		command = hook
	} else if len(os.Args) > 1 && os.Args[1] == helperCommand {
		command = helper
	}
	if err := command(); err != nil {
		log.Printf("tinfoil-egress: %v", err)
		os.Exit(1)
	}
}

func run() error {
	device := flag.Int(boot.InetBrokerFlag, -1, "descriptor of "+boot.InetBrokerDevice+" for the CVM's own namespace")
	flag.Parse()
	if *device < 0 {
		return errors.New("no descriptor of " + boot.InetBrokerDevice)
	}
	unix.CloseOnExec(*device)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	loaded, err := loadPolicy()
	if err != nil {
		return err
	}
	r := &relay{peers: map[netip.Addr]*namespace{}}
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
		if !n.cvm {
			r.peers[n.link.Address] = n
		}
	}
	for _, n := range loaded.namespaces {
		if !n.cvm {
			continue
		}
		streams, err := gateway(*device, unix.SOCK_STREAM)
		if err != nil {
			return err
		}
		datagrams, err := gateway(*device, unix.SOCK_DGRAM)
		if err != nil {
			return err
		}
		if err := n.serve(r, *device, streams, datagrams); err != nil {
			return err
		}
	}
	arrivals, err := listenUnix("unix", boot.EgressNamespaceSocket)
	if err != nil {
		return err
	}
	defer arrivals.Close()
	go accept(arrivals, func(conn net.Conn) {
		var address [net.IPv4len]byte
		_, err := io.ReadFull(conn, address[:])
		conn.Close()
		if err == nil {
			r.attach(netip.AddrFrom4(address))
		}
	})
	// A helper that found no relay listening is found here.
	helpers, err := os.ReadDir(boot.EgressNamespaceDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range helpers {
		if address, err := netip.ParseAddr(entry.Name()); err == nil {
			go r.attach(address)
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
		if err := serveInboundStreams(uint32(port), func() (net.Conn, error) { return r.dialContainer(target) }); err != nil {
			return err
		}
	}
	log.Printf("relaying %d container namespaces and %d inbound TCP ports", len(loaded.namespaces), len(loaded.inboundTCP))
	<-ctx.Done()
	return nil
}

// attach serves the namespace of the container at address with what the helper that listens for the relay there sends, and tells the helper so.
func (r *relay) attach(address netip.Addr) {
	n := r.peers[address]
	if n == nil {
		return
	}
	helper, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(boot.EgressNamespaceDir, address.String()), Net: "unix"})
	if err != nil {
		log.Printf("%s: %v", n.name, err)
		return
	}
	defer helper.Close()
	rights := make([]byte, unix.CmsgSpace(handed*descriptorSize))
	_, received, _, _, err := helper.ReadMsgUnix(make([]byte, 1), rights)
	var descriptors []int
	if messages, _ := unix.ParseSocketControlMessage(rights[:received]); err == nil && len(messages) == 1 {
		descriptors, _ = unix.ParseUnixRights(&messages[0])
	}
	if len(descriptors) != handed {
		for _, fd := range descriptors {
			unix.Close(fd)
		}
		log.Printf("%s: its helper sent %d descriptors: %v", n.name, len(descriptors), err)
		return
	}
	if err = mismatch(descriptors[0], descriptors[1], descriptors[2], address); err == nil {
		err = n.serve(r, descriptors[0], descriptors[1], descriptors[2])
	} else {
		for _, fd := range descriptors {
			unix.Close(fd)
		}
	}
	if err != nil {
		log.Printf("%s: %v", n.name, err)
		return
	}
	helper.Write([]byte{gatewaysTaken})
}

func listenUnix(network, path string) (net.Listener, error) {
	_ = os.Remove(path)
	return net.Listen(network, path)
}
