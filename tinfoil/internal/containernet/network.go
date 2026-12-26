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

// The kernel gives a network namespace its address by AddressSysctl. An AF_INET socket there is an af_unix socket under an abstract name, NamePrefix and then its address and port in hex, and what it sends to any other address comes to the sockets the relay binds in the namespace at GatewayName.
const (
	AddressSysctl = "net.unix.inet_address"
	NamePrefix    = "@inet/"
	GatewayName   = NamePrefix + "gateway\x00\x00\x00\x00\x00"
	// GatewayDevice is the CDI device whose hook has the relay bind a container's gateways before the container's first process runs.
	GatewayDevice = "tinfoil.sh/network=relay"
	// FirstEphemeralPort and LastEphemeralPort bound the ports the kernel draws for a socket that names none.
	FirstEphemeralPort = 32768
	LastEphemeralPort  = 60999
	// DatagramQueueSysctl is how many datagrams an af_unix socket holds unread, under /proc/sys: the kernel's 10 would drop any burst of UDP.
	DatagramQueueSysctl = "net/unix/max_dgram_qlen"
	DatagramQueue       = "1024"

	// StreamConnected is the byte the relay answers a container's stream with once it has reached the destination; any other is the errno the container's connect returns.
	StreamConnected = 0
	// DatagramHeader bytes, an IPv4 address and big-endian port, precede what a gateway takes, a stream or a datagram: where it is to go.
	DatagramHeader = 6
	// MaxDatagram is the largest payload a UDP datagram carries over IPv4.
	MaxDatagram = 65507
)
