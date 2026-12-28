package main

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
)

const fixtureWait = 8 * time.Second

func requireOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Run the socket-creation calls on one OS thread. Relay goroutines operate
// through handed-off descriptors and need no thread in the target namespace.
func inBrokerNet(t *testing.T, target *os.File, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	original, err := os.Open("/proc/thread-self/ns/net")
	if err != nil {
		runtime.UnlockOSThread()
		t.Fatal(err)
	}
	defer original.Close()
	defer func() {
		if err := unix.Setns(int(original.Fd()), unix.CLONE_NEWNET); err != nil {
			t.Fatalf("restore network namespace: %v", err)
		}
		runtime.UnlockOSThread()
	}()
	if target == nil {
		requireOK(t, unix.Unshare(unix.CLONE_NEWNET))
	} else {
		requireOK(t, unix.Setns(int(target.Fd()), unix.CLONE_NEWNET))
	}
	fn()
}

type brokerNet struct {
	n     *namespace
	netns *os.File
	// handed are what a helper keeps: the device and the stream and datagram gateways.
	handed [handed]int
}

func newBrokerNet(t *testing.T, r *relay, address string, networks uint32) *brokerNet {
	t.Helper()
	b := &brokerNet{n: &namespace{
		name:     address,
		link:     runtimeconfig.Link{Address: netip.MustParseAddr(address), Networks: networks, Egress: "closed"},
		sessions: &sessionTable{open: make(map[session]*hostChannel)},
	}}
	r.peers[b.n.link.Address] = b.n
	inBrokerNet(t, nil, func() {
		var err error
		b.netns, err = os.Open("/proc/thread-self/ns/net")
		requireOK(t, err)
		t.Cleanup(func() { b.netns.Close() })
		path := "/proc/sys/" + strings.ReplaceAll(containernet.AddressSysctl, ".", "/")
		requireOK(t, os.WriteFile(path, []byte(address), 0))
		b.handed[0], err = unix.Open(boot.InetBrokerDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
		requireOK(t, err)
		b.handed[1], err = gateway(b.handed[0], unix.SOCK_STREAM)
		requireOK(t, err)
		b.handed[2], err = gateway(b.handed[0], unix.SOCK_DGRAM)
		requireOK(t, err)
		t.Cleanup(func() {
			for _, fd := range b.handed {
				unix.Close(fd)
			}
		})
	})
	t.Cleanup(func() {
		b.n.mu.Lock()
		b.n.release()
		b.n.mu.Unlock()
	})
	return b
}

func (b *brokerNet) start(t *testing.T, r *relay) {
	t.Helper()
	var taken [handed]int
	for i, fd := range b.handed {
		var err error
		taken[i], err = unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		requireOK(t, err)
	}
	requireOK(t, b.n.serve(r, taken[0], taken[1], taken[2]))
}

type brokerServers struct {
	tcp *net.TCPListener
	udp *net.UDPConn
}

func (b *brokerNet) listen(t *testing.T) (servers brokerServers) {
	t.Helper()
	inBrokerNet(t, b.netns, func() {
		var err error
		addr := netip.AddrPortFrom(b.n.link.Address, 0)
		servers.tcp, err = net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(addr))
		requireOK(t, err)
		t.Cleanup(func() { servers.tcp.Close() })
		servers.udp, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
		requireOK(t, err)
		t.Cleanup(func() { servers.udp.Close() })
	})
	return servers
}

func readFixture(t *testing.T, r io.Reader, want string) {
	t.Helper()
	buf := make([]byte, len(want))
	_, err := io.ReadFull(r, buf)
	requireOK(t, err)
	if string(buf) != want {
		t.Fatalf("received %q, want %q", buf, want)
	}
}

func checkBrokerPeer(t *testing.T, source *brokerNet, dest brokerServers, allow bool) {
	t.Helper()
	inBrokerNet(t, source.netns, func() {
		client, err := net.DialTimeout("tcp4", dest.tcp.Addr().String(), fixtureWait)
		if allow {
			requireOK(t, err)
			defer client.Close()
			requireOK(t, dest.tcp.SetDeadline(time.Now().Add(fixtureWait)))
			accepted, err := dest.tcp.AcceptTCP()
			requireOK(t, err)
			defer accepted.Close()
			remote := accepted.RemoteAddr().(*net.TCPAddr).AddrPort()
			local := client.LocalAddr().(*net.TCPAddr).AddrPort()
			if remote.Addr().Unmap() != source.n.link.Address || remote.Port() != local.Port() {
				t.Fatalf("TCP peer %s, want %s port %d", remote, source.n.link.Address, local.Port())
			}
			requireOK(t, client.SetDeadline(time.Now().Add(fixtureWait)))
			requireOK(t, accepted.SetDeadline(time.Now().Add(fixtureWait)))
			_, err = io.WriteString(client, "TCP request")
			requireOK(t, err)
			readFixture(t, accepted, "TCP request")
			_, err = io.WriteString(accepted, "TCP reply")
			requireOK(t, err)
			readFixture(t, client, "TCP reply")
		} else if !errors.Is(err, unix.ENETUNREACH) {
			if client != nil {
				client.Close()
			}
			t.Fatalf("disjoint-network TCP connect: got %v, want ENETUNREACH", err)
		}

		udp, err := net.DialUDP("udp4", nil, dest.udp.LocalAddr().(*net.UDPAddr))
		requireOK(t, err)
		defer udp.Close()
		requireOK(t, udp.SetDeadline(time.Now().Add(fixtureWait)))
		_, err = udp.Write([]byte("UDP request"))
		requireOK(t, err)
		timeout := fixtureWait
		if !allow {
			timeout = 300 * time.Millisecond
		}
		requireOK(t, dest.udp.SetReadDeadline(time.Now().Add(timeout)))
		var buf [64]byte
		n, remote, err := dest.udp.ReadFromUDPAddrPort(buf[:])
		if !allow {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("disjoint-network UDP receive: %q, %v", buf[:n], err)
			}
			return
		}
		requireOK(t, err)
		local := udp.LocalAddr().(*net.UDPAddr).AddrPort()
		if string(buf[:n]) != "UDP request" || remote.Addr().Unmap() != source.n.link.Address || remote.Port() != local.Port() {
			t.Fatalf("UDP request %q from %s, want %s port %d", buf[:n], remote, source.n.link.Address, local.Port())
		}
		_, err = dest.udp.WriteToUDPAddrPort([]byte("UDP reply"), remote)
		requireOK(t, err)
		n, err = udp.Read(buf[:])
		requireOK(t, err)
		if string(buf[:n]) != "UDP reply" {
			t.Fatalf("UDP reply %q", buf[:n])
		}
	})
}

func TestBrokerIntegration(t *testing.T) {
	if os.Getenv("TINFOIL_INET_BROKER_TEST") != "1" {
		t.Skip("requires the broker guest")
	}
	r := &relay{peers: make(map[netip.Addr]*namespace)}
	src := newBrokerNet(t, r, "172.16.90.2", 1)
	peer := newBrokerNet(t, r, "172.16.90.3", 1)
	blocked := newBrokerNet(t, r, "172.16.90.4", 2)
	for _, b := range []*brokerNet{src, peer, blocked} {
		b.start(t, r)
	}
	allowedServers, blockedServers := peer.listen(t), blocked.listen(t)
	checkBrokerPeer(t, src, allowedServers, true)
	checkBrokerPeer(t, src, blockedServers, false)
	t.Log("shared-network TCP/UDP request and reply; disjoint-network TCP and UDP denied")

	// A helper keeps its descriptors while a new relay takes them.
	src.start(t, r)
	peer.start(t, r)
	checkBrokerPeer(t, src, allowedServers, true)
	t.Log("served both namespaces again with active workload listeners")
}
