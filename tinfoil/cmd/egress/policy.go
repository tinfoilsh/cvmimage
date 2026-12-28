package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
)

const (
	httpsPort = "443"
	cvmName   = "cvm"
)

// fixedHosts are the endpoints the CVM's own services reach besides those its measured config names.
var fixedHosts = []string{
	hostOf(boot.TimeRelayURL),
	hostOf(boot.ECRRefreshURL),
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

// fixedEndpoint reports whether a CVM service may reach target, a host and port.
func fixedEndpoint(target string) bool {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	if port == httpsPort && slices.Contains(fixedHosts, host) {
		return true
	}
	// Boot publishes the measured endpoints after the relay has started.
	data, err := os.ReadFile(boot.EgressEndpointsPath)
	var measured []string
	return err == nil && json.Unmarshal(data, &measured) == nil && slices.Contains(measured, net.JoinHostPort(host, port))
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
	data, err := os.ReadFile(boot.EgressPolicyPath)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	var policy containernet.Policy
	if err := json.Unmarshal(data, &policy); err != nil {
		return nil, err
	}
	result.inboundTCP = policy.InboundTCP
	cvm := containernet.Peer{Name: cvmName, Address: netip.MustParseAddr(containernet.CVMAddress), Egress: "closed"}
	result.namespaces = append(result.namespaces, &namespace{Peer: cvm, cvm: true, sessions: &sessionTable{open: map[session]*hostChannel{}}})
	for _, peer := range policy.Peers {
		n := &namespace{Peer: peer, sessions: &sessionTable{open: map[session]*hostChannel{}}}
		for _, target := range peer.TCP {
			if target.TLS && !slices.Contains(result.authenticated, target.Host) {
				result.authenticated = append(result.authenticated, target.Host)
			}
		}
		result.namespaces = append(result.namespaces, n)
	}
	slices.Sort(result.authenticated)
	return result, nil
}
