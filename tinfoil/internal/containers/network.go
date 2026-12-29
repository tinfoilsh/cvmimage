package containers

import (
	"net/netip"
	"slices"

	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
)

// cdiDriver is Docker's name for devices a CDI spec describes.
const cdiDriver = "cdi"

var noResolver = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

// noResolverOptions has musl, which asks from an unconnected socket and so misses the refusal glibc and Go see, not ask noResolver at all.
var noResolverOptions = []string{"timeout:0"}

// namespaceSettings are what the kernel takes a container's address from.
func namespaceSettings(link runtimeconfig.Link) map[string]string {
	return map[string]string{containernet.AddressSysctl: link.Address.String()}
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
