// Package containernet exposes shared constants for in-CVM container
// networks. Both tinfoil-boot and tinfoil-shim reference these to avoid
// drift.
package containernet

const (
	// InternalCIDR holds every container address; the relay never takes a flow to it.
	InternalCIDR = "172.16.0.0/12"

	// LinkCIDR is split into one /30 per container: its portal address, then its own.
	LinkCIDR = "172.16.0.0/16"

	// SyntheticCIDR holds the addresses an allowlist's hosts file gives its entries.
	SyntheticCIDR = "198.18.0.0/15"

	// PolicyAliasCIDR holds the TCP aliases the host binds to deployment peers; open networks reach it.
	PolicyAliasCIDR = "10.254.0.0/24"

	LoopbackCIDR = "127.0.0.0/8"

	// PrimaryResolver and SecondaryResolver are the measured resolvers an open network reaches over UDP.
	PrimaryResolver   = "1.1.1.1"
	SecondaryResolver = "1.0.0.1"

	// WirePrefix names a container's veth to a peer, followed by the peer's link index.
	WirePrefix = "wire"
)
