package main

// Tests reach their upstreams over TCP in place of a portal.
func loopback(address string) portal {
	return portal{network: "tcp", address: address}
}
