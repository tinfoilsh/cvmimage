package runtimeconfig

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/containernet"
)

func TestLinks(t *testing.T) {
	config := &Config{
		ShimCfg:  &shimconfig.Config{UpstreamContainer: "api"},
		Networks: map[string]*NetworkSpec{"web": {Egress: "open"}, "ipc": {Egress: "closed"}},
		Containers: []Container{
			{Name: "api", Networks: []string{"web", "ipc"}},
			{Name: "worker", Networks: []string{"ipc"}},
			{Name: "offline"},
			{Name: "sandbox", Networks: []string{"web"}, Ports: []string{"2300:25565"}},
		},
	}
	prefix, addr := netip.MustParsePrefix, netip.MustParseAddr
	want := map[string]Link{
		"api":     {Index: 0, Portal: addr("172.16.0.1"), Address: addr("172.16.0.2"), Network: "web", Egress: "open"},
		"worker":  {Index: 1, Portal: addr("172.16.0.5"), Address: addr("172.16.0.6"), Egress: "closed"},
		"offline": {Index: 2, Portal: addr("172.16.0.9"), Address: addr("172.16.0.10"), Egress: "closed"},
		"sandbox": {Index: 3, Portal: addr("172.16.0.13"), Address: addr("172.16.0.14"), Network: "web", Egress: "open"},
	}
	got, err := Links(config)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Links() = %+v, %v\nwant %+v", got, err, want)
	}
	wantPeers := map[string][]string{"api": {"worker", "sandbox"}, "worker": {"api"}, "sandbox": {"api"}}
	if peers := Peers(config); !reflect.DeepEqual(peers, wantPeers) {
		t.Fatalf("Peers() = %v, want %v", peers, wantPeers)
	}

	for len(config.Containers) <= 1<<(linkBits-prefix(containernet.LinkCIDR).Bits()) {
		config.Containers = append(config.Containers, Container{Name: fmt.Sprint("extra-", len(config.Containers)), Ports: []string{"1:1"}})
	}
	if _, err := Links(config); err == nil {
		t.Fatal("a container past the link range must be refused, not given another container's link")
	}
}
