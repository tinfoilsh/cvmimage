package inet

import (
	"encoding/binary"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// maxVectors is UIO_MAXIOV.
	maxVectors = 1024

	// Offsets into struct seccomp_data, and from an argument to its high half.
	numberOffset = 0
	archOffset   = 4
	arg0Offset   = 16
	arg1Offset   = 24
	arg2Offset   = 32
	arg4Offset   = 48
	argHighHalf  = 4
)

// The kernel's struct seccomp_notif, seccomp_notif_resp, seccomp_notif_addfd, msghdr, mmsghdr, iovec and sockaddr_in.
type notification struct {
	id      uint64
	pid     uint32
	flags   uint32
	number  int32
	arch    uint32
	pointer uint64
	args    [6]uint64
}

type response struct {
	id    uint64
	value int64
	errno int32
	flags uint32
}

type descriptor struct {
	id          uint64
	flags       uint32
	source      uint32
	target      uint32
	targetFlags uint32
}

type message struct {
	name        uint64
	nameSize    uint32
	_           uint32
	vectors     uint64
	count       uint64
	control     uint64
	controlSize uint64
	flags       int32
	_           int32
}

type batched struct {
	message
	size uint32
	_    uint32
}

type vector struct {
	base, size uint64
}

type sockaddr struct {
	family  uint16
	port    [2]byte
	address [4]byte
	_       [8]byte
}

func bytesOf[T any](value *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(value)), unsafe.Sizeof(*value))
}

func ioctl(fd int, request uintptr, argument unsafe.Pointer) (int, error) {
	for {
		result, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), request, uintptr(argument))
		if errno == 0 {
			return int(result), nil
		}
		if errno != unix.EINTR {
			return -1, errno
		}
	}
}

func hungUp(fd int) bool {
	poll := []unix.PollFd{{Fd: int32(fd)}}
	unix.Poll(poll, 0)
	return poll[0].Revents&unix.POLLHUP != 0
}

// Filter has the calling thread, and what it executes, notified of the socket calls a supervisor carries out, as a container's seccomp profile has it, and returns the descriptor to Serve.
func Filter() (int, error) {
	const (
		load   = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal  = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		result = unix.BPF_RET | unix.BPF_K
	)
	allow, notify := unix.SockFilter{Code: result, K: unix.SECCOMP_RET_ALLOW}, unix.SockFilter{Code: result, K: unix.SECCOMP_RET_USER_NOTIF}
	// on has block, which ends every way it is run, decide one call and no other.
	on := func(number uint32, block ...unix.SockFilter) []unix.SockFilter {
		return append([]unix.SockFilter{{Code: equal, Jf: uint8(len(block)), K: number}}, block...)
	}
	// address notifies of a call that passes an address: either half of the pointer may be the one that is set.
	address := func(offset uint32) []unix.SockFilter {
		return []unix.SockFilter{{Code: load, K: offset}, {Code: equal, Jf: 2}, {Code: load, K: offset + argHighHalf}, {Code: equal, Jt: 1}, notify, allow}
	}
	filter := []unix.SockFilter{
		{Code: load, K: archOffset},
		{Code: equal, Jt: 1, K: unix.AUDIT_ARCH_X86_64},
		allow,
		{Code: load, K: numberOffset},
	}
	filter = append(filter, on(unix.SYS_SOCKET, unix.SockFilter{Code: load, K: arg0Offset}, unix.SockFilter{Code: equal, Jf: 1, K: unix.AF_INET}, notify, allow)...)
	filter = append(filter, on(unix.SYS_SETSOCKOPT,
		unix.SockFilter{Code: load, K: arg1Offset}, unix.SockFilter{Code: equal, Jf: 2, K: unix.SOL_SOCKET},
		unix.SockFilter{Code: load, K: arg2Offset}, unix.SockFilter{Code: equal, Jf: 1, K: unix.SO_REUSEPORT}, notify, allow)...)
	for _, number := range []uint32{unix.SYS_ACCEPT, unix.SYS_ACCEPT4} {
		filter = append(filter, on(number, address(arg1Offset)...)...)
	}
	for _, number := range []uint32{unix.SYS_SENDTO, unix.SYS_RECVFROM} {
		filter = append(filter, on(number, address(arg4Offset)...)...)
	}
	for _, number := range []uint32{unix.SYS_BIND, unix.SYS_CONNECT, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME, unix.SYS_GETSOCKOPT, unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG} {
		filter = append(filter, on(number, notify)...)
	}
	filter = append(filter, allow)
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	listener, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_NEW_LISTENER, uintptr(unsafe.Pointer(&program)))
	if errno != 0 {
		return -1, errno
	}
	return int(listener), nil
}

// valid says that the caller is still in the call, and so that its pid still names it.
func (c *call) valid() bool {
	_, err := ioctl(c.listener, unix.SECCOMP_IOCTL_NOTIF_ID_VALID, unsafe.Pointer(&c.id))
	return err == nil
}

func (c *call) install(fd, flags int) error {
	added := descriptor{id: c.id, flags: unix.SECCOMP_ADDFD_FLAG_SEND, source: uint32(fd)}
	if flags&unix.SOCK_CLOEXEC != 0 {
		added.targetFlags = unix.O_CLOEXEC
	}
	_, err := ioctl(c.listener, unix.SECCOMP_IOCTL_NOTIF_ADDFD, unsafe.Pointer(&added))
	return err
}

// The duplicate is the caller's own open socket: its O_NONBLOCK is not the supervisor's to change.
func (c *call) dup() (int, error) {
	pidfd, err := unix.PidfdOpen(int(c.pid), unix.PIDFD_THREAD)
	if err != nil {
		return -1, errProceed
	}
	defer unix.Close(pidfd)
	fd, err := unix.PidfdGetfd(pidfd, int(int32(c.args[0])), 0)
	if err != nil {
		return -1, errProceed
	}
	if !c.valid() {
		unix.Close(fd)
		return -1, errDone
	}
	return fd, nil
}

func (c *call) read(address uint64, b []byte) error {
	return c.transfer(unix.ProcessVMReadv, []unix.RemoteIovec{{Base: uintptr(address), Len: len(b)}}, b)
}

func (c *call) write(address uint64, b []byte) error {
	return c.transfer(unix.ProcessVMWritev, []unix.RemoteIovec{{Base: uintptr(address), Len: len(b)}}, b)
}

func (c *call) transfer(move func(int, []unix.Iovec, []unix.RemoteIovec, uint) (int, error), buffers []unix.RemoteIovec, b []byte) error {
	if len(b) == 0 {
		return nil
	}
	local := []unix.Iovec{{Base: &b[0]}}
	local[0].SetLen(len(b))
	if n, err := move(int(c.pid), local, buffers, 0); err != nil || n != len(b) {
		return unix.EFAULT
	}
	return nil
}

func (c *call) msghdr(at uint64, limit int) (m message, buffers []unix.RemoteIovec, more bool, err error) {
	if err = c.read(at, bytesOf(&m)); err != nil {
		return m, nil, false, err
	}
	if m.count > maxVectors {
		return m, nil, false, unix.EMSGSIZE
	}
	vectors := make([]vector, m.count)
	if err = c.read(m.vectors, unsafe.Slice((*byte)(unsafe.Pointer(unsafe.SliceData(vectors))), len(vectors)*int(unsafe.Sizeof(vector{})))); err != nil {
		return m, nil, false, err
	}
	for _, v := range vectors {
		if v.size > uint64(limit) {
			v.size, more = uint64(limit), true
		}
		limit -= int(v.size)
		buffers = append(buffers, unix.RemoteIovec{Base: uintptr(v.base), Len: int(v.size)})
	}
	return m, buffers, more, nil
}

func (c *call) address(at, size uint64) (family int, address netip.AddrPort) {
	var raw sockaddr
	size = min(size, uint64(unsafe.Sizeof(raw)))
	if size < uint64(unsafe.Sizeof(raw.family)) || c.read(at, bytesOf(&raw)[:size]) != nil {
		return -1, address
	}
	switch {
	case raw.family != unix.AF_INET:
		return int(raw.family), address
	case size < uint64(unsafe.Sizeof(raw)):
		return -1, address
	}
	return unix.AF_INET, netip.AddrPortFrom(netip.AddrFrom4(raw.address), binary.BigEndian.Uint16(raw.port[:]))
}

// As getsockname does, putAddress cuts the address to the room the caller has and stores its whole size.
func (c *call) putAddress(address netip.AddrPort, at, sizeAt uint64) error {
	raw := sockaddr{family: unix.AF_INET}
	binary.BigEndian.PutUint16(raw.port[:], address.Port())
	if ip := address.Addr(); ip.Is4() {
		raw.address = ip.As4()
	}
	size := uint32(unsafe.Sizeof(raw))
	room, err := c.room(sizeAt)
	if err == nil {
		err = c.write(at, bytesOf(&raw)[:min(room, size)])
	}
	if err == nil {
		err = c.write(sizeAt, bytesOf(&size))
	}
	return err
}

func (c *call) room(sizeAt uint64) (size uint32, err error) {
	if err := c.read(sizeAt, bytesOf(&size)); err != nil {
		return 0, err
	}
	if !c.valid() {
		return 0, errDone
	}
	return size, nil
}
