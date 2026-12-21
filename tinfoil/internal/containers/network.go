package containers

import (
	"context"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
)

const (
	netnsMountPath     = "/tinfoil-netns"
	netnsSuffix        = ".netns"
	holderPollInterval = 50 * time.Millisecond
	// A holder runs as user 0 in a group of its own, holderGroupBase plus its link's index, which names it to the peers it connects to.
	holderGroupBase = 1 << 16
	// Every user of a holder's directories is their owner, user 0, without CAP_DAC_OVERRIDE.
	holderDirMode = 0o700
	holderUser    = "0"
	// The supervisor reads its container's memory and descriptors, and needs no other privilege.
	holderCapability = "SYS_PTRACE"
)

// holderHealth keeps Docker from running the image's health check inside the holder.
var holderHealth = &container.HealthConfig{Test: []string{"NONE"}}

var noResolver = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

// holderDirs are mounted into a holder one by one: it cannot replace the root of a mount, and peers mount its ListenersDir.
var holderDirs = []string{containernet.NotifyDir, containernet.ListenersDir, containernet.LoopbackDir}

func startHolder(ctx context.Context, cli *client.Client, c Container, cfg *Config, link runtimeconfig.Link, debug bool) error {
	dir := containernet.HolderDir(c.Name)
	if err := emptyHolderDir(dir); err != nil {
		return err
	}
	hosts, resolvers, err := namespaceNames(c, cfg, link)
	if err != nil {
		return err
	}
	links, err := runtimeconfig.Links(cfg)
	if err != nil {
		return err
	}
	hostConfig := &container.HostConfig{
		NetworkMode:    "none",
		DNS:            resolvers,
		ExtraHosts:     hosts,
		CapAdd:         []string{holderCapability},
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		ReadonlyRootfs: true,
		Binds:          []string{boot.NetnsBinary + ":" + netnsMountPath + ":ro"},
	}
	pidsLimit := defaultPidsLimit
	hostConfig.Resources.PidsLimit = &pidsLimit
	for _, shared := range holderDirs {
		hostConfig.Binds = append(hostConfig.Binds, filepath.Join(dir, shared)+":"+containernet.HolderMount+"/"+shared)
	}
	if !debug {
		hostConfig.LogConfig = containerLogsOff
	}
	entrypoint := []string{netnsMountPath, "hold", link.Address.String(), link.Portal.String()}
	for _, peer := range runtimeconfig.Peers(cfg)[c.Name] {
		listeners := filepath.Join(containernet.HolderDir(peer), containernet.ListenersDir)
		if err := os.MkdirAll(listeners, holderDirMode); err != nil {
			return err
		}
		address := links[peer].Address.String()
		hostConfig.Binds = append(hostConfig.Binds, listeners+":"+containernet.PeersMount+"/"+address+":ro")
		entrypoint = append(entrypoint, holderGroup(links[peer])+"="+address)
	}
	if link.Egress != "closed" {
		egress := containernet.EgressDir(c.Name)
		if err := os.MkdirAll(egress, holderDirMode); err != nil {
			return err
		}
		hostConfig.Binds = append(hostConfig.Binds, egress+":"+containernet.EgressMount+":ro")
	}
	holder, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:     &container.Config{Image: c.Image, User: holderUser + ":" + holderGroup(link), Entrypoint: entrypoint, Healthcheck: holderHealth},
		HostConfig: hostConfig,
		Name:       c.Name + netnsSuffix,
	})
	if err != nil {
		return err
	}
	if _, err := cli.ContainerStart(ctx, holder.ID, client.ContainerStartOptions{}); err != nil {
		return err
	}
	return waitForHolder(ctx, cli, holder.ID, dir)
}

func holderGroup(link runtimeconfig.Link) string {
	return strconv.Itoa(holderGroupBase + link.Index)
}

// emptyHolderDir removes what an earlier holder left in dir. Peers keep its ListenersDir mounted, so that directory itself stays.
func emptyHolderDir(dir string) error {
	if err := os.MkdirAll(dir, holderDirMode); err != nil {
		return err
	}
	// The earlier holder owned dir, so a symbolic link out of it is refused.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, sockets := range holderDirs {
		if err := root.MkdirAll(sockets, holderDirMode); err != nil {
			return err
		}
		entries, err := fs.ReadDir(root.FS(), sockets)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := root.RemoveAll(filepath.Join(sockets, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// waitForHolder returns once the holder listens on its NotifySocket, without which the runtime cannot start the container.
func waitForHolder(ctx context.Context, cli *client.Client, holder, dir string) error {
	ticker := time.NewTicker(holderPollInterval)
	defer ticker.Stop()
	for {
		if _, err := os.Stat(filepath.Join(dir, containernet.NotifySocket)); err == nil {
			return nil
		}
		inspected, err := cli.ContainerInspect(ctx, holder, client.ContainerInspectOptions{})
		if err != nil {
			return err
		}
		if state := inspected.Container.State; state != nil && !state.Running {
			return fmt.Errorf("holder exited with %d before listening on %s", state.ExitCode, containernet.NotifySocket)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// namespaceNames gives an allowlist network no resolver that answers.
func namespaceNames(c Container, cfg *Config, link runtimeconfig.Link) ([]string, []netip.Addr, error) {
	links, err := runtimeconfig.Links(cfg)
	if err != nil {
		return nil, nil, err
	}
	var hosts []string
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
