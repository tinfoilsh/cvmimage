// Command tinfoil-netns holds a container's network namespace; run privileged, it configures the namespace.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

const (
	// The holder's user owns its sockets; the CVM's services connect to them as root without overriding permissions.
	socketMode     = 0o666
	netnsPath      = "/proc/self/ns/net"
	loopbackDevice = "lo"
	// anyAddressRoute makes every address local, so outbound flows reach the relay sockets.
	anyAddressRoute = "any"
	hostBits        = 32
)

func main() {
	log.SetFlags(0)
	if err := run(os.Args[1:]); err != nil {
		log.Printf("tinfoil-netns: %v", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	switch {
	case len(args) >= 3 && args[0] == "hold":
		return hold(args[1], args[2], args[3:])
	case len(args) == 4 && args[0] == "up":
		return up(args[1], args[2], args[3] == anyAddressRoute)
	case len(args) == 4 && args[0] == "wire":
		return wire(args[1], args[2], args[3])
	default:
		return fmt.Errorf("usage: hold ADDRESS PORTAL [PORT...] | up ADDRESS PORTAL any|none | wire DEVICE PEER ADDRESS")
	}
}

func hold(address, portal string, ports []string) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	control, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: containernet.ControlSocket(containernet.HolderMount), Net: "unixpacket"})
	if err != nil {
		return err
	}
	defer control.Close()
	if err := os.Chmod(containernet.ControlSocket(containernet.HolderMount), socketMode); err != nil {
		return err
	}
	for _, value := range ports {
		port, err := strconv.Atoi(value)
		if err != nil {
			return err
		}
		listener, err := net.Listen("unix", containernet.PortalPath(containernet.HolderMount, port))
		if err != nil {
			return err
		}
		defer listener.Close()
		if err := os.Chmod(containernet.PortalPath(containernet.HolderMount, port), socketMode); err != nil {
			return err
		}
		go servePortal(listener, net.JoinHostPort(address, value), &net.TCPAddr{IP: net.ParseIP(portal)})
	}
	h := &holder{}
	go func() {
		for {
			conn, err := control.AcceptUnix()
			if err != nil {
				return
			}
			go h.serve(conn)
		}
	}()
	<-ctx.Done()
	return nil
}

func servePortal(listener net.Listener, target string, source *net.TCPAddr) {
	dialer := net.Dialer{LocalAddr: source}
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			upstream, err := dialer.Dial("tcp4", target)
			if err != nil {
				client.Close()
				return
			}
			containernet.Splice(client, upstream)
		}()
	}
}

// holder keeps the files it is given, such as the namespace's lookup program and relay map, for as long as it runs.
type holder struct {
	kept []*os.File
}

func (h *holder) serve(conn *net.UnixConn) {
	defer conn.Close()
	request, files, err := containernet.Receive(conn)
	if err != nil {
		return
	}
	reply, err := h.answer(request, files)
	defer containernet.CloseFiles(reply)
	if err != nil {
		containernet.Send(conn, err.Error())
		return
	}
	containernet.Send(conn, containernet.ReplyOK, reply...)
}

func (h *holder) answer(request string, files []*os.File) ([]*os.File, error) {
	fields := strings.Fields(request)
	switch {
	case request == containernet.RequestNetns:
		netns, err := os.Open(netnsPath)
		return []*os.File{netns}, err
	case request == containernet.RequestKeep:
		h.kept = append(h.kept, files...)
		return nil, nil
	case request == containernet.RequestRelay:
		loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
		tcp, err := socket(unix.SOCK_STREAM, netip.AddrPortFrom(loopback, 0), netip.AddrPort{})
		if err != nil {
			return nil, err
		}
		udp, err := socket(unix.SOCK_DGRAM, netip.AddrPortFrom(loopback, 0), netip.AddrPort{})
		if err != nil {
			tcp.Close()
			return nil, err
		}
		var kept []*os.File
		for _, file := range h.kept {
			duplicate, err := dup(file)
			if err != nil {
				containernet.CloseFiles(append(kept, tcp, udp))
				return nil, err
			}
			kept = append(kept, duplicate)
		}
		return append(kept, tcp, udp), nil
	case len(fields) == 3 && fields[0] == containernet.RequestUDP:
		local, localErr := netip.ParseAddrPort(fields[1])
		remote, remoteErr := netip.ParseAddrPort(fields[2])
		if localErr != nil || remoteErr != nil {
			return nil, fmt.Errorf("invalid udp request %q", request)
		}
		flow, err := socket(unix.SOCK_DGRAM, local, remote)
		return []*os.File{flow}, err
	default:
		containernet.CloseFiles(files)
		return nil, fmt.Errorf("unknown request %q", request)
	}
}

func dup(file *os.File) (*os.File, error) {
	fd, err := unix.FcntlInt(file.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), file.Name()), nil
}

func socket(kind int, local, remote netip.AddrPort) (*os.File, error) {
	fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "socket")
	if err := configure(fd, kind, local, remote); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func configure(fd, kind int, local, remote netip.AddrPort) error {
	if kind == unix.SOCK_DGRAM {
		// Every flow's socket shares its original destination with the others to it.
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			return err
		}
		if err := unix.SetsockoptInt(fd, unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1); err != nil {
			return err
		}
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: local.Addr().As4(), Port: int(local.Port())}); err != nil {
		return err
	}
	if kind == unix.SOCK_STREAM {
		return unix.Listen(fd, unix.SOMAXCONN)
	}
	if remote.IsValid() {
		return unix.Connect(fd, &unix.SockaddrInet4{Addr: remote.Addr().As4(), Port: int(remote.Port())})
	}
	return nil
}

func up(address, portal string, anyAddress bool) error {
	loopback, err := netlink.LinkByName(loopbackDevice)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		return err
	}
	own, err := hostAddress(address)
	if err != nil {
		return err
	}
	for _, value := range []string{address, portal} {
		parsed, err := hostAddress(value)
		if err != nil {
			return err
		}
		if err := netlink.AddrAdd(loopback, &netlink.Addr{IPNet: parsed}); err != nil {
			return fmt.Errorf("address %s: %w", value, err)
		}
	}
	if !anyAddress {
		return nil
	}
	return netlink.RouteAdd(&netlink.Route{
		Type: unix.RTN_LOCAL, Table: unix.RT_TABLE_MAIN, Scope: netlink.SCOPE_HOST, LinkIndex: loopback.Attrs().Index,
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, hostBits)}, Src: own.IP,
	})
}

func wire(device, peer, address string) error {
	link, err := netlink.LinkByName(device)
	if err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return err
	}
	destination, err := hostAddress(peer)
	if err != nil {
		return err
	}
	own, err := hostAddress(address)
	if err != nil {
		return err
	}
	return netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK, Dst: destination, Src: own.IP})
}

func hostAddress(value string) (*net.IPNet, error) {
	ip := net.ParseIP(value).To4()
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv4 address %q", value)
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(hostBits, hostBits)}, nil
}
