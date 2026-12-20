package containernet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"tinfoil/internal/runtimeconfig"
)

const linkBits = 30

// Link is a container's network namespace: its own address, and the portal address the CVM reaches it from.
type Link struct {
	Index   int
	Portal  netip.Addr
	Address netip.Addr
	// Network is the container's network with egress, if any.
	Network string
	Egress  string
}

// Links alone decides container addresses; the holder, the relay and the shim only render them.
func Links(config *runtimeconfig.Config) (map[string]Link, error) {
	within := netip.MustParsePrefix(LinkCIDR)
	links := map[string]Link{}
	for index, container := range config.Containers {
		upstream := runtimeconfig.ShimUpstreamSet(config) && container.Name == config.ShimCfg.UpstreamContainer
		if len(container.Networks) == 0 && len(container.Ports) == 0 && !upstream {
			continue
		}
		if index >= 1<<(linkBits-within.Bits()) {
			return nil, fmt.Errorf("container %s: %s holds no /%d link %d", container.Name, LinkCIDR, linkBits, index)
		}
		portal := nth(within, uint32(index)<<(within.Addr().BitLen()-linkBits)+1)
		link := Link{Index: index, Portal: portal, Address: portal.Next(), Egress: "closed"}
		for _, name := range container.Networks {
			if egress := config.Networks[name].Egress; egress != "closed" {
				link.Network, link.Egress = name, egress
			}
		}
		links[container.Name] = link
	}
	return links, nil
}

// Peers maps each container to the others sharing one of its declared networks, in config order.
func Peers(config *runtimeconfig.Config) map[string][]string {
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
	runtimeconfig.AllowEntry
	Address netip.Addr
}

// Allowlist gives each host of an allowlist network a synthetic address, in the order hosts are first listed.
func Allowlist(network *runtimeconfig.NetworkSpec) ([]Allowed, error) {
	addresses := map[string]netip.Addr{}
	var allowed []Allowed
	for _, raw := range network.Allow {
		entry, err := runtimeconfig.ParseAllow(raw)
		if err != nil {
			return nil, err
		}
		entry.Host = strings.ToLower(entry.Host)
		address, seen := addresses[entry.Host]
		if !seen {
			address = nth(netip.MustParsePrefix(SyntheticCIDR), uint32(len(addresses)+1))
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
