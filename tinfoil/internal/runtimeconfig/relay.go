package runtimeconfig

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"

	"tinfoil/internal/containernet"
)

// debugPortFormat reads ReservedDebugPort, the port the debug toolbox serves SSH on in its container.
const debugPortFormat = "%d/tcp"

// NetworkPolicy compiles the validated workload configuration into relay routes.
func NetworkPolicy(config *Config, debug bool) (*containernet.Policy, error) {
	links, err := Links(config)
	if err != nil {
		return nil, err
	}
	inbound, err := ParseInboundPorts(config.CVMNetwork.InboundPorts)
	if err != nil {
		return nil, err
	}
	policy := &containernet.Policy{InboundTCP: make(map[int]netip.AddrPort)}
	for _, c := range config.Containers {
		link := links[c.Name]
		peer := containernet.Peer{Name: c.Name, Address: link.Address, Networks: link.Networks, Egress: link.Egress}
		if link.Egress == "allowlist" {
			allowed, err := Allowlist(config.Networks[link.Network])
			if err != nil {
				return nil, err
			}
			peer.TCP = make(map[netip.AddrPort]containernet.StreamTarget)
			peer.UDP = make(map[netip.AddrPort]string)
			for _, entry := range allowed {
				at := netip.AddrPortFrom(entry.Address, uint16(entry.Port))
				if entry.Scheme == AllowUDP {
					peer.UDP[at] = entry.Host
				} else {
					peer.TCP[at] = containernet.StreamTarget{Host: entry.Host, TLS: entry.Scheme == AllowTLS}
				}
			}
		}
		policy.Peers = append(policy.Peers, peer)
		mappings, err := ParsePorts(c.Ports)
		if err != nil {
			return nil, err
		}
		for _, m := range mappings {
			if !m.UDP && slices.Contains(inbound, InboundPort{Port: m.Host}) {
				policy.InboundTCP[m.Host] = netip.AddrPortFrom(link.Address, uint16(m.Container))
			}
		}
	}
	if debug && HasReservedDebugContainer(config) {
		var port uint16
		if _, err := fmt.Sscanf(ReservedDebugPort, debugPortFormat, &port); err != nil {
			return nil, err
		}
		policy.InboundTCP[ReservedDebugHostPort] = netip.AddrPortFrom(links[ReservedDebugContainerName].Address, port)
	}
	return policy, nil
}

// ServiceEndpoints are taken only from the launch-measured config, including on a debug reload.
func ServiceEndpoints(config *Config) []string {
	var endpoints []string
	for _, raw := range []string{config.ShimCfg.ControlPlane, config.ShimCfg.ATC, config.KeyserverURL} {
		if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
			endpoints = append(endpoints, net.JoinHostPort(parsed.Hostname(), cmp.Or(parsed.Port(), "443")))
		}
	}
	return endpoints
}
