package runtimeconfig

import sharedconfig "github.com/tinfoilsh/tinfoil-config"

const (
	ReservedDebugContainerName = sharedconfig.ReservedDebugContainerName
	ReservedDebugPort          = sharedconfig.ReservedDebugPort
	ReservedDebugHostPort      = sharedconfig.ReservedDebugHostPort
)

type Config = sharedconfig.Config
type CVMNetworkConfig = sharedconfig.CVMNetworkConfig
type NetworkSpec = sharedconfig.NetworkSpec
type ModelSpec = sharedconfig.ModelSpec
type VolumeSpec = sharedconfig.VolumeSpec
type VolumeOverlay = sharedconfig.VolumeOverlay
type Container = sharedconfig.Container
type Healthcheck = sharedconfig.Healthcheck
type AttestedKey = sharedconfig.AttestedKey
type AllowEntry = sharedconfig.AllowEntry
type InboundPort = sharedconfig.InboundPort
type PortMapping = sharedconfig.PortMapping

const (
	AllowTLS = sharedconfig.AllowTLS
	AllowTCP = sharedconfig.AllowTCP
	AllowUDP = sharedconfig.AllowUDP
)

const AttestedKeysContainerDir = sharedconfig.AttestedKeysContainerDir

// The host sockets only the debug toolbox may mount.
const (
	DebugDockerSocketBind  = "/run/docker.sock:/var/run/docker.sock"
	DebugManagerSocketBind = "/run/tinfoil/containers.sock:/run/tinfoil/containers.sock"
)

func AdminSSH(config *Config, debug bool) (*sharedconfig.AdminSSHMapping, error) {
	if debug {
		return nil, nil
	}
	return sharedconfig.AdminSSH(config)
}

func options(debug bool) sharedconfig.Options {
	if debug {
		return sharedconfig.Options{Mode: sharedconfig.HostDebugMode}
	}
	return sharedconfig.Options{}
}

// Decode reads and validates a config. The shared library's root package
// reads only JSON configs, which pin the first JSON cvm-version or a later
// one, so YAML and earlier pins are refused.
func Decode(data []byte, debug bool) (*Config, error) {
	return sharedconfig.Decode(data, options(debug))
}

// DecodeMeasured decodes the measured config and reports whether it holds the
// debug toolbox, which is what puts the guest in debug mode.
func DecodeMeasured(data []byte) (*Config, bool, error) {
	debug := false
	if config, err := Decode(data, true); err == nil {
		debug = HoldsDebugToolbox(config)
	}
	config, err := Decode(data, debug)
	return config, debug, err
}

// HoldsDebugToolbox reports whether config holds the debug toolbox with one
// of its socket mounts.
func HoldsDebugToolbox(config *Config) bool {
	for _, container := range config.Containers {
		if container.Name != ReservedDebugContainerName {
			continue
		}
		for _, volume := range container.Volumes {
			if volume == DebugDockerSocketBind || volume == DebugManagerSocketBind {
				return true
			}
		}
	}
	return false
}

func Validate(config *Config, debug bool) error {
	return sharedconfig.Validate(config, options(debug))
}

func ModelIsIsolated(config *Config, name string) bool {
	return sharedconfig.ModelIsIsolated(config, name)
}

func ReservedDebugRuntimeEnabled(containerName string, debug bool) bool {
	return sharedconfig.ReservedDebugRuntimeEnabled(containerName, options(debug))
}

func ShimUpstreamSet(config *Config) bool {
	return sharedconfig.ShimUpstreamSet(config)
}

func HasReservedDebugContainer(config *Config) bool {
	return sharedconfig.HasReservedDebugContainer(config)
}

func ParsePorts(ports []string) ([]PortMapping, error) {
	return sharedconfig.ParsePorts(ports)
}

func ParseInboundPorts(ports []any) ([]InboundPort, error) {
	return sharedconfig.ParseInboundPorts(ports)
}

func ParseAllow(entry string) (AllowEntry, error) {
	return sharedconfig.ParseAllow(entry)
}

// SealOwner names the container allowed to extend the seal register and its
// uid. The shared config carries no field for this yet, so it is nobody.
func SealOwner(config *Config) (string, int, bool) {
	return "", 0, false
}
