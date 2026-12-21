package containers

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/containernet"
	"tinfoil/internal/runtimeconfig"
)

const (
	netnsMountPath        = "/tinfoil-netns"
	netnsUser             = "65534:65534"
	netnsSuffix           = ".netns"
	netnsExecPollInterval = 50 * time.Millisecond
	disableIPv6Sysctl     = "net.ipv6.conf.all.disable_ipv6"
	// The holder binds original destinations and client addresses on any port.
	unprivilegedPortsSysctl = "net.ipv4.ip_unprivileged_port_start"
	// The holder, running as netnsUser, creates its sockets in its directory.
	holderDirMode         = 0o777
	relayRetryInterval    = 100 * time.Millisecond
	registerRequestPrefix = "register "
)

var noResolver = []netip.Addr{netip.MustParseAddr("127.0.0.1")}

// namespaces makes the second of two peers to start create their wire.
var namespaces = struct {
	sync.Mutex
	ready map[string]bool
}{ready: map[string]bool{}}

func startHolder(ctx context.Context, cli *client.Client, c Container, cfg *Config, link runtimeconfig.Link, debug bool) error {
	dir := containernet.HolderDir(c.Name)
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, holderDirMode); err != nil {
		return err
	}
	if err := os.Chmod(dir, holderDirMode); err != nil {
		return err
	}
	hosts, resolvers, err := namespaceNames(c, cfg, link)
	if err != nil {
		return err
	}
	hostConfig := &container.HostConfig{
		NetworkMode:    "none",
		DNS:            resolvers,
		ExtraHosts:     hosts,
		Sysctls:        map[string]string{slowStartAfterIdleSysctl: slowStartAfterIdleOff, disableIPv6Sysctl: "1", unprivilegedPortsSysctl: "0"},
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		ReadonlyRootfs: true,
		Binds:          []string{boot.NetnsBinary + ":" + netnsMountPath + ":ro", dir + ":" + containernet.HolderMount},
	}
	if !debug {
		hostConfig.LogConfig = containerLogsOff
	}
	entrypoint := []string{netnsMountPath, "hold", link.Address.String(), link.Portal.String()}
	for _, port := range portalPorts(c, cfg) {
		entrypoint = append(entrypoint, strconv.Itoa(port))
	}
	holder, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:     &container.Config{Image: c.Image, User: netnsUser, Entrypoint: entrypoint},
		HostConfig: hostConfig,
		Name:       c.Name + netnsSuffix,
	})
	if err != nil {
		return err
	}
	if _, err := cli.ContainerStart(ctx, holder.ID, client.ContainerStartOptions{}); err != nil {
		return err
	}
	route := "none"
	if link.Egress != "closed" || receivesUDP(c) {
		route = "any"
	}
	if err := runInNetns(ctx, cli, holder.ID, []string{netnsMountPath, "up", link.Address.String(), link.Portal.String(), route}); err != nil {
		return err
	}
	if err := connectPeers(ctx, cli, c.Name, cfg); err != nil {
		return fmt.Errorf("wires: %w", err)
	}
	if link.Egress == "closed" {
		return nil
	}
	if err := attachEgress(dir); err != nil {
		return fmt.Errorf("egress: %w", err)
	}
	registrar.add(c.Name)
	return nil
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

// portalPorts are the container's TCP ports the CVM reaches: the shim's upstream port and every published port.
func portalPorts(c Container, cfg *Config) []int {
	var ports []int
	if runtimeconfig.ShimUpstreamSet(cfg) && c.Name == cfg.ShimCfg.UpstreamContainer {
		ports = append(ports, cfg.ShimCfg.UpstreamPort)
	}
	mappings, _ := runtimeconfig.ParsePorts(c.Ports)
	for _, mapping := range mappings {
		if !mapping.UDP && !slices.Contains(ports, mapping.Container) {
			ports = append(ports, mapping.Container)
		}
	}
	return ports
}

func receivesUDP(c Container) bool {
	mappings, _ := runtimeconfig.ParsePorts(c.Ports)
	return slices.ContainsFunc(mappings, func(mapping runtimeconfig.PortMapping) bool { return mapping.UDP })
}

// connectPeers creates a veth pair to each peer whose namespace is ready, then marks name's namespace ready.
func connectPeers(ctx context.Context, cli *client.Client, name string, cfg *Config) error {
	links, err := runtimeconfig.Links(cfg)
	if err != nil {
		return err
	}
	namespaces.Lock()
	defer namespaces.Unlock()
	own, err := holderNetns(name)
	if err != nil {
		return err
	}
	defer own.Close()
	for _, peer := range runtimeconfig.Peers(cfg)[name] {
		if !namespaces.ready[peer] {
			continue
		}
		peerNetns, err := holderNetns(peer)
		if err != nil {
			return err
		}
		ownDevice, peerDevice := containernet.WirePrefix+strconv.Itoa(links[peer].Index), containernet.WirePrefix+strconv.Itoa(links[name].Index)
		err = netlink.LinkAdd(&netlink.Veth{
			LinkAttrs:     netlink.LinkAttrs{Name: ownDevice, Namespace: netlink.NsFd(own.Fd())},
			PeerName:      peerDevice,
			PeerNamespace: netlink.NsFd(peerNetns.Fd()),
		})
		peerNetns.Close()
		if err != nil {
			return fmt.Errorf("%s to %s: %w", name, peer, err)
		}
		ownAddress, peerAddress := links[name].Address.String(), links[peer].Address.String()
		if err := runInNetns(ctx, cli, name+netnsSuffix, []string{netnsMountPath, "wire", ownDevice, peerAddress, ownAddress}); err != nil {
			return err
		}
		if err := runInNetns(ctx, cli, peer+netnsSuffix, []string{netnsMountPath, "wire", peerDevice, ownAddress, peerAddress}); err != nil {
			return err
		}
	}
	namespaces.ready[name] = true
	return nil
}

func holderNetns(name string) (*os.File, error) {
	files, err := containernet.Ask(containernet.HolderDir(name), containernet.RequestNetns)
	if err != nil {
		return nil, err
	}
	if len(files) != 1 {
		containernet.CloseFiles(files)
		return nil, fmt.Errorf("holder %s answered with %d files", name, len(files))
	}
	return files[0], nil
}

// attachEgress leaves the holder the only owner of the program's link and relay map.
func attachEgress(dir string) error {
	netns, err := containernet.Ask(dir, containernet.RequestNetns)
	if err != nil {
		return err
	}
	defer containernet.CloseFiles(netns)
	attached, relays, err := attachRelayLookup(netns[0])
	if err != nil {
		return err
	}
	defer attached.Close()
	defer relays.Close()
	linkFD, err := dupFile(attached.FD())
	if err != nil {
		return err
	}
	mapFD, err := dupFile(relays.FD())
	if err != nil {
		linkFD.Close()
		return err
	}
	defer containernet.CloseFiles([]*os.File{linkFD, mapFD})
	_, err = containernet.Ask(dir, containernet.RequestKeep, linkFD, mapFD)
	return err
}

func dupFile(fd int) (*os.File, error) {
	duplicate, err := dupFD(uintptr(fd))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(duplicate), "bpf"), nil
}

func dupFD(fd uintptr) (int, error) {
	return unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0)
}

// relayRegistrar hands each egress namespace's relay sockets to the relay, and again whenever the relay restarts.
type relayRegistrar struct {
	mu    sync.Mutex
	conn  *net.UnixConn
	names map[string]bool
}

var registrar = &relayRegistrar{names: map[string]bool{}}

func (r *relayRegistrar) add(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.names[name] = true
	if r.conn != nil {
		logRegistration(name, register(r.conn, name))
	}
}

func (r *relayRegistrar) remove(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.names, name)
}

// KeepRelayRegistered registers the egress namespaces again whenever the relay restarts.
func KeepRelayRegistered(ctx context.Context, config *Config) {
	if config != nil {
		links, _ := runtimeconfig.Links(config)
		registrar.mu.Lock()
		for name, link := range links {
			if link.Egress != "closed" {
				registrar.names[name] = true
			}
		}
		registrar.mu.Unlock()
	}
	address := &net.UnixAddr{Name: boot.EgressRegisterSocket, Net: "unixpacket"}
	for ctx.Err() == nil {
		conn, err := net.DialUnix("unixpacket", nil, address)
		if err != nil {
			time.Sleep(relayRetryInterval)
			continue
		}
		registrar.mu.Lock()
		registrar.conn = conn
		for name := range registrar.names {
			logRegistration(name, register(conn, name))
		}
		registrar.mu.Unlock()
		// The relay never writes, so this read ends only when the relay exits.
		go func() { <-ctx.Done(); conn.Close() }()
		conn.Read(make([]byte, 1))
		registrar.mu.Lock()
		registrar.conn = nil
		registrar.mu.Unlock()
		conn.Close()
	}
}

func logRegistration(name string, err error) {
	if err != nil {
		log.Printf("Registering %s with the relay: %v", name, err)
	}
}

// register asks name's holder for new relay sockets, puts them in its relay map, and hands them to the relay.
func register(conn *net.UnixConn, name string) error {
	files, err := containernet.Ask(containernet.HolderDir(name), containernet.RequestRelay)
	if err != nil {
		return err
	}
	defer containernet.CloseFiles(files)
	// The holder answers with what it keeps, the link and the relay map, then the relay sockets.
	if len(files) != 4 {
		return fmt.Errorf("holder answered with %d files", len(files))
	}
	mapFD, err := dupFD(files[1].Fd())
	if err != nil {
		return err
	}
	relays, err := ebpf.NewMapFromFD(mapFD)
	if err != nil {
		unix.Close(mapFD)
		return err
	}
	defer relays.Close()
	if err := setRelaySockets(relays, files[2], files[3]); err != nil {
		return err
	}
	return containernet.Send(conn, registerRequestPrefix+name, files[2], files[3])
}

// runInNetns gives command the privileges to configure the namespace, which the placeholder itself never holds.
func runInNetns(ctx context.Context, cli *client.Client, holder string, command []string) error {
	created, err := cli.ExecCreate(ctx, holder, client.ExecCreateOptions{User: "0:0", Privileged: true, Cmd: command})
	if err != nil {
		return err
	}
	if _, err := cli.ExecStart(ctx, created.ID, client.ExecStartOptions{Detach: true}); err != nil {
		return err
	}
	ticker := time.NewTicker(netnsExecPollInterval)
	defer ticker.Stop()
	for {
		inspected, err := cli.ExecInspect(ctx, created.ID, client.ExecInspectOptions{})
		if err != nil {
			return err
		}
		if !inspected.Running {
			if inspected.ExitCode != 0 {
				return fmt.Errorf("%s exited with %d", strings.Join(command, " "), inspected.ExitCode)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// forgetNamespace drops name's namespace before its holder is removed.
func forgetNamespace(name string) {
	namespaces.Lock()
	delete(namespaces.ready, name)
	namespaces.Unlock()
	registrar.remove(name)
	os.RemoveAll(containernet.HolderDir(name))
}
