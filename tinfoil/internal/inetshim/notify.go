package inetshim

import (
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// maxVectors is UIO_MAXIOV, sockTypeMask SOCK_TYPE_MASK, sockMax SOCK_MAX, protocolMax IPPROTO_MAX, and maxAddress the size of a sockaddr_storage.
	maxVectors   = 1024
	sockTypeMask = 0xf
	sockMax      = 11
	protocolMax  = 263
	maxAddress   = 128
	// restart is ERESTARTSYS: the kernel has the caller take its signal and then make the call again, or fail it with EINTR where the signal's handler asks so.
	restart = unix.Errno(512)
	// A task's pending and blocked signals are in statusFile of its directory under procPath.
	procPath   = "/proc"
	statusFile = "status"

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

// hungUp says that the other end of fd is gone, or that fd has one of events: with POLLRDHUP that the other end sends no more, with POLLIN that there is something to take.
func hungUp(fd int, events int16) bool {
	poll := []unix.PollFd{{Fd: int32(fd), Events: events}}
	unix.Poll(poll, 0)
	return poll[0].Revents&(unix.POLLHUP|events) != 0
}

// Filter has the calling thread, and what it executes, notified of the socket calls a supervisor carries out, and returns the descriptor to Serve. A filter of another making is to notify of the same calls: every accept among them, and sendto and recvfrom where they name an address.
func Filter() (int, error) {
	// A caller that only a fatal signal takes out of a call cannot make the call again while it is still being answered.
	return filter(unix.SECCOMP_FILTER_FLAG_NEW_LISTENER | unix.SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV)
}

func filter(flags uintptr) (int, error) {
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
	for _, number := range []uint32{unix.SYS_SENDTO, unix.SYS_RECVFROM} {
		filter = append(filter, on(number, address(arg4Offset)...)...)
	}
	for _, number := range []uint32{unix.SYS_BIND, unix.SYS_CONNECT, unix.SYS_ACCEPT, unix.SYS_ACCEPT4, unix.SYS_GETSOCKNAME, unix.SYS_GETPEERNAME, unix.SYS_GETSOCKOPT, unix.SYS_SENDMSG, unix.SYS_RECVMSG, unix.SYS_SENDMMSG, unix.SYS_RECVMMSG} {
		filter = append(filter, on(number, notify)...)
	}
	filter = append(filter, allow)
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	listener, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&program)))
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

// interrupted says that a signal waits for the caller, which a filter such as Filter's keeps from it until the call is answered. A signal for the whole process counts for its first thread alone: that is the one the kernel has take it, and any other would be given the answer of an interrupted call with no signal to make it one.
func (c *call) interrupted() bool {
	status, _ := os.ReadFile(filepath.Join(procPath, strconv.Itoa(int(c.pid)), statusFile))
	var own, shared, blocked, caught uint64
	var first, alone bool
	for line := range strings.Lines(string(status)) {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		mask, _ := strconv.ParseUint(value, 16, 64)
		switch name {
		case "Tgid":
			first = value == strconv.Itoa(int(c.pid))
		case "Threads":
			alone = value == "1"
		case "SigCgt":
			caught = mask
		case "SigPnd":
			own = mask
		case "ShdPnd":
			shared = mask
		case "SigBlk":
			blocked = mask
		}
	}
	if first {
		own |= shared
	}
	c.patient = !first || alone || caught == 0
	return own&^blocked != 0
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
		return -1, short(err)
	}
	defer unix.Close(pidfd)
	fd, err := unix.PidfdGetfd(pidfd, int(int32(c.args[0])), 0)
	if err != nil {
		return -1, short(err)
	}
	if !c.valid() {
		unix.Close(fd)
		return -1, errDone
	}
	return fd, nil
}

// short keeps a supervisor that is out of descriptors or memory from leaving to the kernel, and so to the socket that stands for the caller's, a call it would have answered.
func short(err error) error {
	if err == unix.EMFILE || err == unix.ENFILE || err == unix.ENOMEM {
		return unix.ENFILE
	}
	return errProceed
}

func (c *call) read(address uint64, b []byte) error {
	return c.transfer(unix.ProcessVMReadv, []unix.RemoteIovec{{Base: uintptr(address), Len: len(b)}}, b)
}

func (c *call) write(address uint64, b []byte) error {
	// The memory of a caller that has left the call is no longer the call's to write.
	if !c.valid() {
		return errDone
	}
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
	// As with Linux, the size of a name that is not there is no size.
	if m.name == 0 {
		m.nameSize = 0
	}
	if int32(m.nameSize) < 0 {
		return m, nil, false, unix.EINVAL
	}
	m.nameSize = min(m.nameSize, maxAddress)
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

// address reads the address a call names, and gives the error Linux has for one that is no whole IPv4 address. The family is -1 when not even that could be read.
func (c *call) address(at, size uint64) (family int, address netip.AddrPort, err error) {
	var raw sockaddr
	length := int(int32(size))
	switch {
	case length < 0 || length > maxAddress:
		return -1, address, unix.EINVAL
	case c.read(at, bytesOf(&raw)[:min(length, int(unsafe.Sizeof(raw)))]) != nil:
		return -1, address, unix.EFAULT
	case length < int(unsafe.Sizeof(raw.family)):
		return -1, address, unix.EINVAL
	}
	family, address = int(raw.family), netip.AddrPortFrom(netip.AddrFrom4(raw.address), binary.BigEndian.Uint16(raw.port[:]))
	switch {
	case length < int(unsafe.Sizeof(raw)):
		return family, address, unix.EINVAL
	case family != unix.AF_INET:
		return family, address, unix.EAFNOSUPPORT
	}
	return family, address, nil
}

// As getsockname does, putAddress cuts the address to the room the caller has and stores its whole size.
func (c *call) putAddress(address netip.AddrPort, at, sizeAt uint64) error {
	raw := sockaddr{family: unix.AF_INET}
	binary.BigEndian.PutUint16(raw.port[:], address.Port())
	if ip := address.Addr().Unmap(); ip.Is4() {
		raw.address = ip.As4()
	}
	size := uint32(unsafe.Sizeof(raw))
	room, err := c.room(sizeAt)
	// As Linux does, the size goes first: it is there even when the address has nowhere to go.
	if err == nil {
		err = c.write(sizeAt, bytesOf(&size))
	}
	if err == nil {
		err = c.write(at, bytesOf(&raw)[:min(room, size)])
	}
	return err
}

func (c *call) room(sizeAt uint64) (size uint32, err error) {
	if err := c.read(sizeAt, bytesOf(&size)); err != nil {
		return 0, err
	}
	if int32(size) < 0 {
		return 0, unix.EINVAL
	}
	if !c.valid() {
		return 0, errDone
	}
	return size, nil
}
