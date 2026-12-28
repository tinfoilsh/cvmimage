package containernet

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctl numbers and wire layouts are defined in kernel/inet-broker/inet_broker.h.
const (
	socketRequest = 0x400cb701
	infoRequest   = 0x8010b702
)

// BrokerSocket returns an af_unix socket of sotype, which does not block, where the AF_INET sockets of the namespace device was opened in have theirs. The kernel binds it: at the gateway's name for no at, else at the name of the AF_INET socket at at, which it refuses for an address a socket of that namespace could itself have.
func BrokerSocket(device, sotype int, at netip.AddrPort) (int, error) {
	// request is struct ib_bind of kernel/inet-broker/inet_broker.h.
	request := struct {
		sotype  uint32
		address [net.IPv4len]byte
		port    [2]byte
		_       uint16
	}{sotype: uint32(sotype)}
	if at.IsValid() {
		request.address = at.Addr().As4()
		binary.BigEndian.PutUint16(request.port[:], at.Port())
	}
	fd, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(device), socketRequest, uintptr(unsafe.Pointer(&request)))
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// Gateway returns a socket bound where the kernel sends what leaves that namespace.
func Gateway(device, sotype int) (int, error) {
	fd, err := BrokerSocket(device, sotype, netip.AddrPort{})
	if err == nil && sotype == unix.SOCK_STREAM {
		if err = unix.Listen(fd, unix.SOMAXCONN); err != nil {
			unix.Close(fd)
		}
	}
	if err != nil {
		return -1, err
	}
	return fd, nil
}

// Identity reads struct ib_info after the controller's gateways have been created.
func Identity(device int) (netip.Addr, uint64, error) {
	var info struct {
		Cookie   uint64
		Address  [4]byte
		Reserved uint32
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(device), infoRequest, uintptr(unsafe.Pointer(&info)))
	if errno != 0 {
		return netip.Addr{}, 0, errno
	}
	return netip.AddrFrom4(info.Address), info.Cookie, nil
}
