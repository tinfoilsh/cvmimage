package containers

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"tinfoil/internal/containernet"
)

// Offsets into struct bpf_sk_lookup, the program's context.
const (
	lookupProtocol       = 12
	lookupLocalIP4       = 40
	lookupIngressIfindex = 64
)

// The relay map's keys and the program's verdicts.
const (
	relayTCPKey     uint32 = 0
	relayUDPKey     uint32 = 1
	relayMapEntries        = 2
	loopbackIfindex        = 1
	lookupDrop             = 0
	lookupPass             = 1
)

// relayLookup is the spike's program; the address tests compare in network byte order, as the context holds it.
func relayLookup(relays *ebpf.Map) asm.Instructions {
	loopbackMask, loopback := wordMask(containernet.LoopbackCIDR)
	internalMask, internal := wordMask(containernet.InternalCIDR)
	return asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadMem(asm.R2, asm.R6, lookupIngressIfindex, asm.Word),
		asm.JNE.Imm(asm.R2, loopbackIfindex, "pass"),
		asm.LoadMem(asm.R2, asm.R6, lookupLocalIP4, asm.Word),
		asm.Mov.Reg(asm.R3, asm.R2),
		asm.And.Imm(asm.R3, loopbackMask),
		asm.JEq.Imm(asm.R3, loopback, "pass"),
		asm.Mov.Reg(asm.R3, asm.R2),
		asm.And.Imm(asm.R3, internalMask),
		asm.JEq.Imm(asm.R3, internal, "pass"),
		asm.LoadMem(asm.R2, asm.R6, lookupProtocol, asm.Word),
		asm.Mov.Imm(asm.R4, int32(relayTCPKey)),
		asm.JEq.Imm(asm.R2, unix.IPPROTO_TCP, "have"),
		asm.Mov.Imm(asm.R4, int32(relayUDPKey)),
		asm.JNE.Imm(asm.R2, unix.IPPROTO_UDP, "pass"),
		asm.StoreMem(asm.RFP, -4, asm.R4, asm.Word).WithSymbol("have"),
		asm.LoadMapPtr(asm.R1, relays.FD()),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		// No relay socket: the ordinary lookup runs and finds nothing.
		asm.JEq.Imm(asm.R0, 0, "pass"),
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.R7),
		asm.Mov.Imm(asm.R3, 0),
		asm.FnSkAssign.Call(),
		asm.Mov.Reg(asm.R8, asm.R0),
		asm.Mov.Reg(asm.R1, asm.R7),
		asm.FnSkRelease.Call(),
		asm.JNE.Imm(asm.R8, 0, "drop"),
		asm.Mov.Imm(asm.R0, lookupPass).WithSymbol("pass"),
		asm.Return(),
		asm.Mov.Imm(asm.R0, lookupDrop).WithSymbol("drop"),
		asm.Return(),
	}
}

func wordMask(cidr string) (mask, network int32) {
	prefix := netip.MustParsePrefix(cidr)
	return int32(binary.LittleEndian.Uint32(net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen()))),
		int32(binary.LittleEndian.Uint32(prefix.Masked().Addr().AsSlice()))
}

// attachRelayLookup's link and map stay attached only while a descriptor of each is open.
func attachRelayLookup(netns *os.File) (*link.NetNsLink, *ebpf.Map, error) {
	relays, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.SockMap, KeySize: 4, ValueSize: 8, MaxEntries: relayMapEntries})
	if err != nil {
		return nil, nil, err
	}
	program, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SkLookup, AttachType: ebpf.AttachSkLookup, License: "GPL", Instructions: relayLookup(relays)})
	if err != nil {
		relays.Close()
		return nil, nil, err
	}
	defer program.Close()
	attached, err := link.AttachNetNs(int(netns.Fd()), program)
	if err != nil {
		relays.Close()
		return nil, nil, err
	}
	return attached, relays, nil
}

func setRelaySockets(relays *ebpf.Map, tcp, udp *os.File) error {
	if err := relays.Update(relayTCPKey, uint64(tcp.Fd()), ebpf.UpdateAny); err != nil {
		return err
	}
	return relays.Update(relayUDPKey, uint64(udp.Fd()), ebpf.UpdateAny)
}
