package main

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
	"tinfoil/internal/ecrregistry"
	"tinfoil/internal/runtimeconfig"
)

const (
	httpsPort = "443"
	// debugPortFormat reads runtimeconfig.ReservedDebugPort, the port the debug toolbox serves SSH on in its container.
	debugPortFormat = "%d/tcp"
	cvmName         = "cvm"
)

// fixedHosts are the endpoints the CVM's own services reach besides those its measured config names.
var fixedHosts = []string{
	hostOf(boot.TimeRelayURL),
	hostOf(ecrregistry.RefreshURL),
	"acme-v02.api.letsencrypt.org",
	"acme-staging-v02.api.letsencrypt.org",
	"api.cloudflare.com",
}

// nonPublicPrefixes are never reached from an open network.
var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix(containernet.LoopbackCIDR),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix(containernet.InternalCIDR),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix(containernet.SyntheticCIDR),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("240.0.0.0/4"),
}

func hostOf(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func internal(address netip.Addr) bool {
	return netip.MustParsePrefix(containernet.LoopbackCIDR).Contains(address) || netip.MustParsePrefix(containernet.InternalCIDR).Contains(address)
}

func public(address netip.Addr) bool {
	return address.Is4() && !slices.ContainsFunc(nonPublicPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

// measuredConfig is the verified config, read when needed because the relay starts before boot writes it.
func measuredConfig() (*runtimeconfig.Config, bool, error) {
	data, err := os.ReadFile(boot.ConfigPath)
	if err != nil {
		return nil, false, err
	}
	return runtimeconfig.DecodeMeasured(data)
}

// fixedEndpoint reports whether a CVM service may reach target, a host and port.
func fixedEndpoint(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	endpoints := []string{}
	for _, fixed := range fixedHosts {
		endpoints = append(endpoints, net.JoinHostPort(fixed, httpsPort))
	}
	if config, _, err := measuredConfig(); err == nil {
		for _, raw := range []string{config.ShimCfg.ControlPlane, config.ShimCfg.ATC, config.KeyserverURL} {
			if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
				endpoints = append(endpoints, net.JoinHostPort(parsed.Hostname(), cmp.Or(parsed.Port(), httpsPort)))
			}
		}
	}
	return slices.Contains(endpoints, net.JoinHostPort(host, port))
}

// pullEndpoint admits any name on 443: registries redirect blobs to CDNs, and images are pinned by digest.
func pullEndpoint(target string) bool {
	_, port, err := net.SplitHostPort(target)
	return err == nil && (port == httpsPort || fixedEndpoint(target))
}

type policy struct {
	namespaces []*namespace
	inboundTCP map[int]netip.AddrPort
	// authenticated holds every host an allowlist reaches over TLS.
	authenticated []string
}

// dialContainer connects to a port a container listens on, from the CVM's address.
func (r *relay) dialContainer(target netip.AddrPort) (net.Conn, error) {
	peer := r.peers[target.Addr()]
	if peer == nil {
		return nil, unix.EHOSTUNREACH
	}
	return peer.open(netip.AddrPortFrom(netip.MustParseAddr(containernet.CVMAddress), 0), target)
}

func loadPolicy() (*policy, error) {
	result := &policy{inboundTCP: map[int]netip.AddrPort{}}
	_, debug, err := measuredConfig()
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(boot.RuntimeConfigPath)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	config, err := runtimeconfig.Decode(data, debug)
	if err != nil {
		return nil, err
	}
	links, err := runtimeconfig.Links(config)
	if err != nil {
		return nil, err
	}
	inbound, err := runtimeconfig.ParseInboundPorts(config.CVMNetwork.InboundPorts)
	if err != nil {
		return nil, err
	}
	cvm := runtimeconfig.Link{Address: netip.MustParseAddr(containernet.CVMAddress), Egress: "closed"}
	result.namespaces = append(result.namespaces, &namespace{name: cvmName, link: cvm, cvm: true, sessions: &sessionTable{open: map[session]*hostChannel{}}})
	for _, container := range config.Containers {
		link := links[container.Name]
		{
			n := &namespace{name: container.Name, link: link, allowed: map[string]runtimeconfig.Allowed{}, sessions: &sessionTable{open: map[session]*hostChannel{}}}
			if link.Egress == "allowlist" {
				allowed, err := runtimeconfig.Allowlist(config.Networks[link.Network])
				if err != nil {
					return nil, err
				}
				for _, entry := range allowed {
					n.allowed[allowKey(entry.Scheme == runtimeconfig.AllowUDP, netip.AddrPortFrom(entry.Address, uint16(entry.Port)))] = entry
					if entry.Scheme == runtimeconfig.AllowTLS && !slices.Contains(result.authenticated, entry.Host) {
						result.authenticated = append(result.authenticated, entry.Host)
					}
				}
			}
			result.namespaces = append(result.namespaces, n)
		}
		mappings, err := runtimeconfig.ParsePorts(container.Ports)
		if err != nil {
			return nil, err
		}
		for _, mapping := range mappings {
			if mapping.UDP || !slices.Contains(inbound, runtimeconfig.InboundPort{Port: mapping.Host}) {
				continue
			}
			result.inboundTCP[mapping.Host] = netip.AddrPortFrom(link.Address, uint16(mapping.Container))
		}
	}
	if debug && runtimeconfig.HasReservedDebugContainer(config) {
		var port int
		if _, err := fmt.Sscanf(runtimeconfig.ReservedDebugPort, debugPortFormat, &port); err != nil {
			return nil, err
		}
		result.inboundTCP[runtimeconfig.ReservedDebugHostPort] = netip.AddrPortFrom(links[runtimeconfig.ReservedDebugContainerName].Address, uint16(port))
	}
	return result, nil
}

func allowKey(udp bool, destination netip.AddrPort) string {
	if udp {
		return runtimeconfig.AllowUDP + " " + destination.String()
	}
	return destination.String()
}
