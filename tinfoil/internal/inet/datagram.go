package inet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"path/filepath"

	inetshim "github.com/tinfoilsh/inet-shim"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// carrier takes the datagrams of a UDP socket to the egress relay and back, each behind the address it is to or from.
type carrier struct {
	*net.UnixConn
	message []byte
}

func (s *sockets) Datagrams(netip.AddrPort) (inetshim.Conn, error) {
	if s.Egress == "" {
		return nil, unix.ENETUNREACH
	}
	address := &net.UnixAddr{Name: filepath.Join(s.Egress, containernet.DatagramSocket), Net: "unixpacket"}
	conn, err := net.DialUnix(address.Net, nil, address)
	if err != nil {
		return nil, err
	}
	return &carrier{conn, make([]byte, containernet.DatagramHeader+containernet.MaxDatagram)}, nil
}

func (c *carrier) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		n, err := c.Read(c.message)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		if n >= containernet.DatagramHeader {
			return copy(b, c.message[containernet.DatagramHeader:n]), unpack(c.message), nil
		}
	}
}

func (c *carrier) WriteToUDPAddrPort(b []byte, to netip.AddrPort) (int, error) {
	containernet.SendOrDrop(c.UnixConn, append(pack(to), b...), nil)
	return len(b), nil
}

func pack(address netip.AddrPort) []byte {
	return binary.BigEndian.AppendUint16(address.Addr().AsSlice(), address.Port())
}

func unpack(header []byte) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4([net.IPv4len]byte(header)), binary.BigEndian.Uint16(header[net.IPv4len:]))
}

// Containers have no UDP between them, nor on loopback.
func (s *sockets) Refused(to netip.Addr) error {
	switch {
	case to.IsLoopback() || to.IsUnspecified() || internal.Contains(to):
		return unix.ECONNREFUSED
	case s.Egress == "":
		return unix.ENETUNREACH
	}
	return nil
}
