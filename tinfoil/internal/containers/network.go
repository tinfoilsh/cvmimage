package containers

import (
	"net/netip"
	"slices"
	"strconv"

	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
)

var noResolver = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

// namespaceSettings are what the kernel takes a container's address, peers and way out of the CVM from.
func namespaceSettings(link runtimeconfig.Link) map[string]string {
	relay := containernet.NoRelay
	if link.Egress != "closed" {
		relay = containernet.RelayPort
	}
	return map[string]string{
		containernet.AddressSysctl:  link.Address.String(),
		containernet.NetworksSysctl: strconv.FormatUint(uint64(link.Networks), 10),
		containernet.RelaySysctl:    strconv.Itoa(relay),
	}
}

// namespaceNames gives an allowlist network no resolver that answers.
func namespaceNames(c Container, cfg *Config, links map[string]runtimeconfig.Link) ([]string, []netip.Addr, error) {
	link := links[c.Name]
	hosts := []string{c.Name + ":" + link.Address.String()}
	for _, peer := range runtimeconfig.Peers(cfg)[c.Name] {
		hosts = append(hosts, peer+":"+links[peer].Address.String())
	}
	switch link.Egress {
	case "open":
		return hosts, []netip.Addr{netip.MustParseAddr(containernet.PrimaryResolver), netip.MustParseAddr(containernet.SecondaryResolver)}, nil
	case "allowlist":
		allowed, err := runtimeconfig.Allowlist(cfg.Networks[link.Network])
		if err != nil {
			return nil, nil, err
		}
		for _, entry := range allowed {
			if host := entry.Host + ":" + entry.Address.String(); !slices.Contains(hosts, host) {
				hosts = append(hosts, host)
			}
		}
	}
	return hosts, noResolver, nil
}
