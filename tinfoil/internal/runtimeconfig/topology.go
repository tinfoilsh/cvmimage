package runtimeconfig

import (
	"encoding/binary"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"tinfoil/internal/containernet"
)

// maxNetworks is how many networks a container's Networks has bits for.
const maxNetworks = 32

// Link is a container's place among the others: its address and the networks it is on.
type Link struct {
	Address netip.Addr
	// Networks has one bit per declared network the container is on; two containers reach each other when they share one.
	Networks uint32
	// Network is the container's network with egress, if any.
	Network string
	Egress  string
	// Relay is the port the relay takes this container's traffic for outside the CVM on, containernet.NoRelay without egress.
	Relay uint16
}

// Links alone decides container addresses and which network has which bit.
func Links(config *Config) (map[string]Link, error) {
	within := netip.MustParsePrefix(containernet.LinkCIDR)
	networks := slices.Sorted(maps.Keys(config.Networks))
	if len(networks) > maxNetworks {
		return nil, fmt.Errorf("%d networks declared, more than the %d a CVM has", len(networks), maxNetworks)
	}
	links := map[string]Link{}
	address := netip.MustParseAddr(containernet.CVMAddress)
	for index, container := range config.Containers {
		// The last address of the range is its broadcast address.
		if address = address.Next(); !within.Contains(address.Next()) {
			return nil, fmt.Errorf("container %s: %s holds no more addresses", container.Name, containernet.LinkCIDR)
		}
		link := Link{Address: address, Egress: "closed"}
		for _, name := range container.Networks {
			if index := slices.Index(networks, name); index >= 0 {
				link.Networks |= 1 << index
			}
			if egress := config.Networks[name].Egress; egress != "closed" {
				link.Network, link.Egress = name, egress
			}
		}
		if link.Egress != "closed" {
			link.Relay = uint16(containernet.RelayPort + index)
		}
		links[container.Name] = link
	}
	return links, nil
}

// Peers maps each container to the others sharing one of its declared networks, in config order.
func Peers(config *Config) map[string][]string {
	peers := map[string][]string{}
	for _, container := range config.Containers {
		for _, other := range config.Containers {
			shared := slices.ContainsFunc(container.Networks, func(name string) bool { return slices.Contains(other.Networks, name) })
			if other.Name != container.Name && shared {
				peers[container.Name] = append(peers[container.Name], other.Name)
			}
		}
	}
	return peers
}

// Allowed is an allowlist entry and the address its host has in the container's hosts file.
type Allowed struct {
	AllowEntry
	Address netip.Addr
}

// Allowlist gives each host of an allowlist network a synthetic address, in the order hosts are first listed.
func Allowlist(network *NetworkSpec) ([]Allowed, error) {
	addresses := map[string]netip.Addr{}
	var allowed []Allowed
	for _, raw := range network.Allow {
		entry, err := ParseAllow(raw)
		if err != nil {
			return nil, err
		}
		entry.Host = strings.ToLower(entry.Host)
		address, seen := addresses[entry.Host]
		if !seen {
			address = nth(netip.MustParsePrefix(containernet.SyntheticCIDR), uint32(len(addresses)+1))
			addresses[entry.Host] = address
		}
		allowed = append(allowed, Allowed{AllowEntry: entry, Address: address})
	}
	return allowed, nil
}

func nth(prefix netip.Prefix, offset uint32) netip.Addr {
	base := binary.BigEndian.Uint32(prefix.Addr().AsSlice()) + offset
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, base)))
}
