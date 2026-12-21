package containers

import (
	"encoding/json"
	"path/filepath"
	"slices"

	"github.com/moby/profiles/seccomp"
	"github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// The arguments that decide whether a call needs the holder's supervisor.
const (
	socketDomain    = 0
	acceptAddress   = 1
	optionLevel     = 1
	optionName      = 2
	datagramAddress = 4
	noAddress       = 0
)

// emulatedCalls replace every rule Docker's profile has for the calls they name.
func emulatedCalls() []specs.LinuxSyscall {
	unsupported := uint(unix.EAFNOSUPPORT)
	when := func(index uint, op specs.LinuxSeccompOperator, value uint64) []specs.LinuxSeccompArg {
		return []specs.LinuxSeccompArg{{Index: index, Value: value, Op: op}}
	}
	return []specs.LinuxSyscall{
		{Names: []string{"socket"}, Action: specs.ActAllow, Args: when(socketDomain, specs.OpEqualTo, unix.AF_UNIX)},
		{Names: []string{"socket"}, Action: specs.ActAllow, Args: when(socketDomain, specs.OpEqualTo, unix.AF_NETLINK)},
		{Names: []string{"socket"}, Action: specs.ActNotify, Args: when(socketDomain, specs.OpEqualTo, unix.AF_INET)},
		{Names: []string{"socket"}, Action: specs.ActErrno, ErrnoRet: &unsupported, Args: when(socketDomain, specs.OpEqualTo, unix.AF_INET6)},
		{Names: []string{"bind", "connect", "getsockname", "getpeername", "getsockopt", "sendmsg", "recvmsg", "sendmmsg", "recvmmsg"}, Action: specs.ActNotify},
		{Names: []string{"accept", "accept4"}, Action: specs.ActAllow, Args: when(acceptAddress, specs.OpEqualTo, noAddress)},
		{Names: []string{"accept", "accept4"}, Action: specs.ActNotify, Args: when(acceptAddress, specs.OpNotEqual, noAddress)},
		{Names: []string{"sendto", "recvfrom"}, Action: specs.ActAllow, Args: when(datagramAddress, specs.OpEqualTo, noAddress)},
		{Names: []string{"sendto", "recvfrom"}, Action: specs.ActNotify, Args: when(datagramAddress, specs.OpNotEqual, noAddress)},
		{Names: []string{"setsockopt"}, Action: specs.ActAllow, Args: append(when(optionLevel, specs.OpEqualTo, unix.SOL_SOCKET), when(optionName, specs.OpNotEqual, unix.SO_REUSEPORT)...)},
		{Names: []string{"setsockopt"}, Action: specs.ActNotify, Args: append(when(optionLevel, specs.OpEqualTo, unix.SOL_SOCKET), when(optionName, specs.OpEqualTo, unix.SO_REUSEPORT)...)},
		{Names: []string{"setsockopt"}, Action: specs.ActNotify, Args: when(optionLevel, specs.OpNotEqual, unix.SOL_SOCKET)},
	}
}

// seccompProfile is Docker's default profile with the internet socket calls of container sent to its holder.
func seccompProfile(container string) (string, error) {
	profile := seccomp.DefaultProfile()
	profile.ListenerPath = filepath.Join(containernet.HolderDir(container), containernet.NotifySocket)
	emulated := emulatedCalls()
	profile.Syscalls = slices.DeleteFunc(profile.Syscalls, func(rule *seccomp.Syscall) bool {
		rule.Names = slices.DeleteFunc(rule.Names, func(name string) bool {
			return slices.ContainsFunc(emulated, func(call specs.LinuxSyscall) bool { return slices.Contains(call.Names, name) })
		})
		return len(rule.Names) == 0
	})
	for _, call := range emulated {
		profile.Syscalls = append(profile.Syscalls, &seccomp.Syscall{LinuxSyscall: call})
	}
	encoded, err := json.Marshal(profile)
	return string(encoded), err
}
