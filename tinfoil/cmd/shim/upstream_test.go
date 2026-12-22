package main

import (
	"net"
	"strconv"
	"testing"
)

// loopback gives the portal to a TCP address, as a container's own is one.
func loopback(t *testing.T, address string) portal {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return portal{address: host, port: number}
}
