package containernet

import "net/netip"

// Policy is the network-only view published by the container manager for the relay.
type Policy struct {
	Peers      []Peer
	InboundTCP map[int]netip.AddrPort
}

type Peer struct {
	Name     string
	Address  netip.Addr
	Networks uint32
	Egress   string
	// Allowlist keys are the synthetic IPv4 address and port seen by the workload.
	TCP map[netip.AddrPort]StreamTarget
	UDP map[netip.AddrPort]string
}

type StreamTarget struct {
	Host string
	TLS  bool
}
