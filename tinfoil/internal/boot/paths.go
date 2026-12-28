package boot

const (
	RamdiskDir = "/mnt/ramdisk"
	PublicDir  = RamdiskDir + "/public"
	PrivateDir = RamdiskDir + "/private"

	// Public — mounted read-only into containers as /tinfoil.
	ConfigPath          = PublicDir + "/config.json"
	AttestationMount    = PublicDir + "/attestation.sock"
	ContainerStatusPath = PublicDir + "/container-status.json"
	PublicModelsDir     = PublicDir + "/models"
	MWPDir              = PublicDir + "/mwp"
	MPKDir              = PublicDir + "/mpk" // Legacy alias directory for MWP mounts.
	ContainerModelsDir  = "/tinfoil/models"

	ContainerAttestationSocket = "/tinfoil/attestation.sock"

	// Private — not globally mounted into containers (mode 0700). Explicit grants
	// for models, attested keys, and the attestation socket are read-only exceptions.
	AttestedKeysDir       = PrivateDir + "/attested-keys"
	AttestationSocket     = PrivateDir + "/attestation.sock"
	TLSDir                = PrivateDir + "/tls"
	TLSCertPath           = TLSDir + "/cert.pem"
	TLSKeyPath            = TLSDir + "/key.pem"
	HPKEKeyPath           = PrivateDir + "/hpke_key.json"
	CollateralRequestPath = PrivateDir + "/collateral-request.json"
	ShimConfigPath        = PrivateDir + "/shim.json"
	ExternalConfigPath    = PrivateDir + "/external-config.json"
	PrivateModelsDir      = PrivateDir + "/models"
	RuntimeConfigPath     = PrivateDir + "/runtime-config.json"
	RuntimeBootedPath     = PrivateDir + "/runtime-booted"
	DockerConfigDir       = PrivateDir + "/docker-config"
	DockerConfigPath      = DockerConfigDir + "/config.json"
	GCloudKeyPath         = PrivateDir + "/gcloud_key.json"
	CacheDir              = PrivateDir + "/tfshim-cache"
	StatePath             = PrivateDir + "/boot-state.json"
	ClockConfirmedPath    = PrivateDir + "/clock-confirmed"

	// NVIDIABootstrapStatusPath is the fixed PID 1 to tinfoil-boot handoff
	// for NVIDIA bring-up readiness.
	NVIDIABootstrapStatusPath = "/run/tinfoil/nvidia-bootstrap-status"
	VolumeControlDir          = "/run/tinfoil/volumes"
	VolumeDataDir             = "/run/tinfoil/volumedata"
	VolumeSocketName          = "control.sock"
	SealRegisterPath          = "/sys/devices/virtual/misc/tdx_guest/measurements/rtmr3:sha384"
	ContainersReadyPath       = "/run/tinfoil/containers.ready"
	TimeRelayURL              = "https://atc.tinfoil.sh"
	ECRRefreshURL             = "https://api.tinfoil.sh/api/internal/registry/ecr/token"
	ShimPIDPath               = "/run/tinfoil/pids/tinfoil-shim.pid"
	EgressPIDPath             = "/run/tinfoil/pids/tinfoil-egress.pid"

	// The relay takes the CVM's own connections on EgressSocket.
	NetworkDir          = "/run/tinfoil/network"
	EgressPolicyPath    = NetworkDir + "/policy.json"
	EgressEndpointsPath = NetworkDir + "/endpoints.json"
	EgressUID           = 144
	EgressDir           = NetworkDir + "/relay"
	EgressSocket        = EgressDir + "/connect.sock"
	// EgressNamespaceDir holds a socket per container address, where the helper in that container's network namespace hands the relay sockets made there. A helper says it listens on EgressNamespaceSocket.
	EgressNamespaceDir    = NetworkDir + "/namespaces"
	EgressNamespaceSocket = EgressDir + "/namespaces.sock"
	// EgressProxyAddress is the relay's CONNECT listener for image pulls, which dockerd uses as its proxy.
	EgressProxyAddress = "127.0.0.1:3128"
	// EgressCADir is the mount point of the relay’s public CA bundle inside allowlist containers.
	EgressCADir         = "/run/tinfoil/egress-ca"
	EgressCABundle      = EgressCADir + "/ca-bundle.pem"
	EgressCAHostDir     = NetworkDir + "/ca"
	EgressCAHostBundle  = EgressCAHostDir + "/ca-bundle.pem"
	HTTPChallengeSocket = NetworkDir + "/acme/http01.sock"

	// ShimListenPort is the public TLS port served by tinfoil-shim.
	ShimListenPort = 443

	// HTTPChallengePort is the plaintext-HTTP port served by tinfoil-boot
	// during cert-proxy + tls-challenge.
	HTTPChallengePort = 80

	// HostConnectPort and HostDatagramPort are the host's vsock services for outbound streams and datagrams.
	HostConnectPort  = 4100
	HostDatagramPort = 4101

	// InitBinary is PID 1 after the measured root replaces the initrd.
	InitBinary         = "/usr/bin/tinfoil-pid1"
	BootBinary         = "/usr/bin/tinfoil-boot"
	ContainersBinary   = "/usr/bin/tinfoil-containers"
	ContainersSocket   = "/run/tinfoil/containers.sock"
	LifecycleSocketDir = "/run/tinfoil/lifecycle"
	LifecycleSocket    = LifecycleSocketDir + "/lifecycle.sock"
	// InetBrokerDevice makes whoever opened it sockets where the AF_INET sockets of the opener's network namespace have theirs. PID 1 opens it for the relay and names the descriptor with InetBrokerFlag.
	InetBrokerDevice   = "/dev/inet-broker"
	InetBrokerFlag     = "broker-fd"
	NetworkHookBinary  = "/usr/bin/tinfoil-network-hook"
	EgressBinary       = "/usr/bin/tinfoil-egress"
	TimeBinary         = "/usr/bin/tinfoil-time"
	VolumeWorkerBinary = "/usr/bin/tinfoil-volume-worker"
	ShimBinary         = "/usr/bin/tinfoil-shim"
)
