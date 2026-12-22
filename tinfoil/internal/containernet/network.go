// Package containernet exposes shared constants for in-CVM container
// networks. Both tinfoil-boot and tinfoil-shim reference these to avoid
// drift.
package containernet

const (
	// InternalCIDR holds every container address; the relay never takes a flow to it.
	InternalCIDR = "172.16.0.0/12"

	// LinkCIDR holds CVMAddress and, after it, one address per container.
	LinkCIDR = "172.16.0.0/16"

	// CVMAddress is where containers see the CVM's own services connect from.
	CVMAddress = "172.16.0.1"

	// SyntheticCIDR holds the addresses an allowlist's hosts file gives its entries.
	SyntheticCIDR = "198.18.0.0/15"

	// PolicyAliasCIDR holds the TCP aliases the host binds to deployment peers; open networks reach it.
	PolicyAliasCIDR = "10.254.0.0/24"

	LoopbackCIDR = "127.0.0.0/8"

	// PrimaryResolver and SecondaryResolver are the measured resolvers an open network reaches over UDP.
	PrimaryResolver   = "1.1.1.1"
	SecondaryResolver = "1.0.0.1"
)

// The kernel gives a network namespace its sockets by these settings: its address, a bit per network it is on, and the port of its relay.
const (
	AddressSysctl  = "net.unix.inet_address"
	NetworksSysctl = "net.unix.inet_networks"
	RelaySysctl    = "net.unix.inet_relay"

	// RelayPort is the first of the ports, one per container, where the relay in the CVM's own namespace takes what containers send outside the CVM.
	RelayPort = 1
	// NoRelay is the RelaySysctl of a namespace that reaches nothing outside the CVM.
	NoRelay = 0

	// StreamConnected is the byte the relay answers a container's stream with once it has reached the destination; any other is the errno the container's connect returns.
	StreamConnected = 0
	// DatagramHeader bytes, an IPv4 address and big-endian port, precede each datagram between a container and the relay: where it is to go, or where it is from.
	DatagramHeader = 6
	// MaxDatagram is the largest payload a UDP datagram carries over IPv4.
	MaxDatagram = 65507
)
