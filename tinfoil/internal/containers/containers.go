package containers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/distribution/reference"
	dockerconfig "github.com/docker/cli/cli/config"
	"github.com/docker/go-units"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"tinfoil/internal/boot"
	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/containernet"
	"tinfoil/internal/ecrregistry"
	"tinfoil/internal/runtimeconfig"
	"tinfoil/internal/secretstore"
)

const (
	healthPollInterval       = time.Second
	defaultPidsLimit   int64 = 65536
)

// trustStoreVariables point the usual TLS libraries at the egress bundle.
var trustStoreVariables = []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"}

// containerLogsOff keeps no container output. Nothing in the CVM reads it
// outside debug mode, and it can hold whatever a workload prints about the
// requests it serves. Debug mode leaves Docker's default, which keeps all of
// it.
var containerLogsOff = container.LogConfig{Type: "none"}

// launchContainersAndWaitHealthy launches all containers in parallel with
// health checking. Each container is tracked as a substage of "containers"
// with per-phase sub-substages (pull, start, healthy).
func LaunchAndWaitHealthy(ctx context.Context, tracker *boot.Tracker, config *Config, extConfig *shimconfig.ExternalConfig, secrets secretstore.Store, debug bool) error {
	return LaunchAndWaitHealthyExcept(ctx, tracker, config, extConfig, secrets, debug, nil)
}

func LaunchAndWaitHealthyExcept(ctx context.Context, tracker *boot.Tracker, config *Config, extConfig *shimconfig.ExternalConfig, secrets secretstore.Store, debug bool, preserved map[string]bool) error {
	if len(config.Containers) == 0 {
		log.Println("No containers to launch")
		tracker.Record(boot.StageContainers, boot.StatusSkipped, 0, "no containers")
		return nil
	}

	cli, err := newDockerClient()
	if err != nil {
		return fmt.Errorf("creating docker client: %w", err)
	}
	defer cli.Close()

	launchContainers := containersToLaunch(config.Containers, preserved)
	if len(launchContainers) == 0 {
		log.Println("No containers to launch")
		tracker.Record(boot.StageContainers, boot.StatusSkipped, 0, "all containers preserved")
		return nil
	}

	start := time.Now()

	// Initialize substages: one per container, each with phase sub-substages.
	var substages []boot.Stage
	for _, c := range launchContainers {
		phases := []boot.Stage{
			{Name: "pull", Status: boot.StatusPending},
			{Name: "start", Status: boot.StatusPending},
		}
		if c.Healthcheck != nil {
			phases = append(phases, boot.Stage{Name: "healthy", Status: boot.StatusPending})
		}
		substages = append(substages, boot.Stage{
			Name:   c.Name,
			Status: boot.StatusPending,
			Stages: phases,
		})
	}
	tracker.RecordSubstages(boot.StageContainers, substages)

	// Launch all containers in parallel. Each goroutine handles the full
	// lifecycle: pull → start → wait-healthy.
	var mu sync.Mutex
	flush := func() { tracker.RecordSubstages(boot.StageContainers, substages) }
	images := make([]string, len(launchContainers))
	for i, c := range launchContainers {
		images[i] = c.Image
	}
	pulls := pullImagesInOrder(ctx, images, func(ctx context.Context, image string) error {
		return pullImage(ctx, cli, image)
	})

	errs := make([]error, len(launchContainers))
	var wg sync.WaitGroup
	for i, c := range launchContainers {
		wg.Add(1)
		go func(i int, c Container) {
			defer wg.Done()
			errs[i] = runContainer(ctx, cli, pulls, c, config, extConfig, secrets, &substages, &mu, flush, debug)
		}(i, c)
	}
	wg.Wait()

	var failures []string
	for _, err := range errs {
		if err != nil {
			failures = append(failures, err.Error())
		}
	}
	if len(failures) > 0 {
		detail := strings.Join(failures, "; ")
		tracker.Record(boot.StageContainers, boot.StatusFailed, time.Since(start), detail)
		return fmt.Errorf("container failures: %s", detail)
	}

	tracker.Record(boot.StageContainers, boot.StatusOK, time.Since(start), "")
	return nil
}

func containersToLaunch(configured []Container, preserved map[string]bool) []Container {
	if len(preserved) == 0 {
		return configured
	}
	launch := make([]Container, 0, len(configured))
	for _, current := range configured {
		if !preserved[current.Name] {
			launch = append(launch, current)
		}
	}
	return launch
}

func RemoveManagedExcept(ctx context.Context, config *Config, preserved map[string]bool) error {
	if config == nil {
		return nil
	}
	cli, err := newDockerClient()
	if err != nil {
		return fmt.Errorf("creating docker client: %w", err)
	}
	defer cli.Close()
	var errs []error
	for _, declared := range config.Containers {
		if preserved[declared.Name] {
			continue
		}
		for _, name := range []string{declared.Name, declared.Name + netnsSuffix} {
			_, err := cli.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true})
			if err != nil && !cerrdefs.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("removing %s: %w", name, err))
			}
		}
	}
	return errors.Join(errs...)
}

// runContainer handles the full lifecycle of a single container:
// pull → create+start → wait-healthy. Substage updates are mutex-protected.
func runContainer(
	ctx context.Context,
	cli *client.Client,
	pulls *imagePulls,
	c Container,
	cfg *Config,
	extConfig *shimconfig.ExternalConfig,
	secrets secretstore.Store,
	substages *[]boot.Stage,
	mu *sync.Mutex,
	flush func(),
	debug bool,
) error {
	cStart := time.Now()

	record := func(phase, status string, d time.Duration, detail string) {
		mu.Lock()
		updateSubstagePhase(substages, c.Name, phase, status, d, detail)
		flush()
		mu.Unlock()
	}
	finish := func(status, detail string) {
		mu.Lock()
		updateSubstage(substages, c.Name, status, time.Since(cStart), detail)
		flush()
		mu.Unlock()
	}

	// Pull
	pullStart := time.Now()
	log.Printf("Pulling image %s (%s)", c.Name, c.Image)
	if err := pulls.Wait(ctx, c.Image); err != nil {
		detail := fmt.Sprintf("pulling image: %v", err)
		record("pull", boot.StatusFailed, time.Since(pullStart), detail)
		finish(boot.StatusFailed, detail)
		return fmt.Errorf("%s: %s", c.Name, detail)
	}
	record("pull", boot.StatusOK, time.Since(pullStart), "")

	// Create + start
	startPhase := time.Now()
	if err := createAndStartContainer(ctx, cli, c, cfg, extConfig, secrets, debug); err != nil {
		detail := fmt.Sprintf("starting: %v", err)
		record("start", boot.StatusFailed, time.Since(startPhase), detail)
		finish(boot.StatusFailed, detail)
		return fmt.Errorf("%s: %s", c.Name, detail)
	}
	record("start", boot.StatusOK, time.Since(startPhase), "")

	if c.Healthcheck == nil {
		finish(boot.StatusOK, "")
		return nil
	}

	// Wait for Docker health verdict
	healthStart := time.Now()
	ticker := time.NewTicker(healthPollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		result, err := cli.ContainerInspect(ctx, c.Name, client.ContainerInspectOptions{})
		info := result.Container
		if err != nil || info.State == nil || info.State.Health == nil {
			continue
		}
		switch info.State.Health.Status {
		case container.Healthy:
			record("healthy", boot.StatusOK, time.Since(healthStart), "")
			finish(boot.StatusOK, "")
			log.Printf("Container %s is healthy", c.Name)
			return nil
		case container.Unhealthy:
			detail := "unhealthy"
			if msg := lastHealthLog(info.State.Health); msg != "" {
				detail = msg
			}
			record("healthy", boot.StatusFailed, time.Since(healthStart), detail)
			finish(boot.StatusFailed, detail)
			log.Printf("Container %s is unhealthy: %s", c.Name, detail)
			return fmt.Errorf("%s: %s", c.Name, detail)
		}
	}
}

func updateSubstage(substages *[]boot.Stage, name, status string, duration time.Duration, detail string) {
	for i := range *substages {
		if (*substages)[i].Name == name {
			(*substages)[i].Status = status
			(*substages)[i].Duration = duration
			(*substages)[i].Detail = detail
			return
		}
	}
}

func updateSubstagePhase(substages *[]boot.Stage, containerName, phase, status string, duration time.Duration, detail string) {
	for i := range *substages {
		if (*substages)[i].Name == containerName {
			for j := range (*substages)[i].Stages {
				if (*substages)[i].Stages[j].Name == phase {
					(*substages)[i].Stages[j].Status = status
					(*substages)[i].Stages[j].Duration = duration
					(*substages)[i].Stages[j].Detail = detail
					return
				}
			}
			return
		}
	}
}

func lastHealthLog(h *container.Health) string {
	if h == nil || len(h.Log) == 0 {
		return ""
	}
	last := h.Log[len(h.Log)-1]
	if last.Output != "" {
		return last.Output
	}
	return fmt.Sprintf("exit %d", last.ExitCode)
}

func createAndStartContainer(ctx context.Context, cli *client.Client, c Container, cfg *Config, extConfig *shimconfig.ExternalConfig, secrets secretstore.Store, debug bool) error {
	containerConfig, hostConfig, links, err := buildContainerCreateSpec(c, cfg, extConfig, secrets, debug)
	if err != nil {
		return err
	}
	if err := startHolder(ctx, cli, c, cfg, links, debug); err != nil {
		return fmt.Errorf("starting network: %w", err)
	}
	if c.CVMAdmin {
		// Docker gives a privileged container no seccomp profile, so its command asks the holder to serve it. With an entrypoint set Docker fills in nothing from the image, so that is done here by Docker's own rule.
		if len(containerConfig.Entrypoint) == 0 {
			image, err := cli.ImageInspect(ctx, c.Image)
			if err != nil {
				return fmt.Errorf("inspecting image: %w", err)
			}
			if image.Config != nil {
				if len(containerConfig.Cmd) == 0 {
					containerConfig.Cmd = image.Config.Cmd
				}
				if containerConfig.Entrypoint == nil {
					containerConfig.Entrypoint = image.Config.Entrypoint
				}
			}
		}
		containerConfig.Entrypoint = append([]string{netnsMountPath, containernet.JoinCommand}, containerConfig.Entrypoint...)
	}

	log.Printf("Creating container %s", c.Name)

	resp, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config:     containerConfig,
		HostConfig: hostConfig,
		Name:       c.Name,
	})
	if err != nil {
		return fmt.Errorf("creating container: %w", err)
	}

	if _, err := cli.ContainerStart(ctx, resp.ID, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("starting container: %w", err)
	}

	log.Printf("Started container %s (%s)", c.Name, resp.ID[:12])
	return nil
}

func buildContainerCreateSpec(c Container, cfg *Config, extConfig *shimconfig.ExternalConfig, secrets secretstore.Store, debug bool) (*container.Config, *container.HostConfig, map[string]runtimeconfig.Link, error) {
	if c.Image == "" {
		return nil, nil, nil, fmt.Errorf("no image specified for container %s", c.Name)
	}

	// Build environment variables
	env := buildEnv(c.Env, c.Secrets, extConfig, secrets)

	// Container configuration
	containerConfig := &container.Config{
		Image:       c.Image,
		Env:         env,
		Cmd:         c.Command,
		Entrypoint:  c.Entrypoint,
		WorkingDir:  c.WorkingDir,
		User:        c.User,
		StopSignal:  c.StopSignal,
		StopTimeout: c.StopTimeout,
	}

	// Healthcheck
	if c.Healthcheck != nil {
		containerConfig.Healthcheck = &container.HealthConfig{
			Test:        c.Healthcheck.Test,
			Interval:    parseDuration(c.Healthcheck.Interval),
			Timeout:     parseDuration(c.Healthcheck.Timeout),
			Retries:     c.Healthcheck.Retries,
			StartPeriod: parseDuration(c.Healthcheck.StartPeriod),
			// Without it Docker's first probe waits a full interval, which gates boot.
			StartInterval: healthPollInterval,
		}
	}

	pidsLimit := c.PidsLimit
	if pidsLimit == nil {
		n := defaultPidsLimit
		pidsLimit = &n
	}

	links, err := runtimeconfig.Links(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	link := links[c.Name]

	// Host configuration
	hostConfig := &container.HostConfig{
		Runtime:        c.Runtime,
		IpcMode:        container.IpcMode(c.IPC),
		PidMode:        container.PidMode(c.PidMode),
		CapAdd:         c.CapAdd,
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges:true"},
		ReadonlyRootfs: c.ReadOnly == nil && !c.CVMAdmin || c.ReadOnly != nil && *c.ReadOnly,
		Tmpfs:          c.Tmpfs,
		Binds:          []string{boot.PublicDir + ":/tinfoil:ro"},
	}
	if !debug {
		hostConfig.LogConfig = containerLogsOff
	}
	if c.CVMAdmin {
		containerConfig.User = "0:0"
		hostConfig.Privileged = true
		hostConfig.CapDrop = nil
		// Explicitly override the daemon-wide NNP default for this profile only.
		hostConfig.SecurityOpt = []string{"no-new-privileges:false"}
		hostConfig.Binds = append(hostConfig.Binds, boot.LifecycleSocketDir+":"+boot.LifecycleSocketDir+":ro",
			boot.NetnsBinary+":"+netnsMountPath+":ro",
			filepath.Join(containernet.HolderDir(c.Name), containernet.NotifyDir)+":"+containernet.HolderMount+"/"+containernet.NotifyDir)
	}
	if c.Attestation {
		hostConfig.Binds = append(hostConfig.Binds, boot.AttestationSocket+":"+boot.ContainerAttestationSocket+":ro")
	}
	for _, model := range c.Models {
		hostConfig.Binds = append(hostConfig.Binds,
			boot.PrivateModelsDir+"/"+model+":"+boot.ContainerModelsDir+"/"+model+":ro",
		)
	}
	for _, id := range c.Keys {
		hostConfig.Binds = append(hostConfig.Binds, boot.AttestedKeysDir+"/"+id+":"+runtimeconfig.AttestedKeysContainerDir+"/"+id+":ro")
	}
	hostConfig.Resources.PidsLimit = pidsLimit
	hostConfig.NetworkMode = container.NetworkMode("container:" + c.Name + netnsSuffix)
	if link.Egress == "allowlist" {
		allowed, err := runtimeconfig.Allowlist(cfg.Networks[link.Network])
		if err != nil {
			return nil, nil, nil, err
		}
		// The relay publishes its bundle only when it answers some entry with its own certificate.
		if slices.ContainsFunc(allowed, func(entry runtimeconfig.Allowed) bool { return entry.Scheme == runtimeconfig.AllowTLS }) {
			hostConfig.Binds = append(hostConfig.Binds, boot.EgressCADir+":"+boot.EgressCADir+":ro")
			for _, variable := range trustStoreVariables {
				containerConfig.Env = append(containerConfig.Env, variable+"="+boot.EgressCABundle)
			}
		}
	}

	// Restart policy
	if c.Restart != "" {
		hostConfig.RestartPolicy = container.RestartPolicy{Name: container.RestartPolicyMode(c.Restart)}
	}

	// Resource limits
	if c.ShmSize != "" {
		if size, err := units.RAMInBytes(c.ShmSize); err == nil {
			hostConfig.ShmSize = size
		}
	} else if avail := containerMemoryBytes(&c, cfg); avail > 0 {
		// Matching the kernel's default tmpfs sizing (50% of RAM).
		hostConfig.ShmSize = avail / 2
	}
	if c.Memory != "" {
		if mem, err := units.RAMInBytes(c.Memory); err == nil {
			hostConfig.Resources.Memory = mem
		}
	}
	if c.CPUs > 0 {
		hostConfig.Resources.NanoCPUs = int64(c.CPUs * 1e9)
	}
	for _, device := range c.Devices {
		hostConfig.Devices = append(hostConfig.Devices, container.DeviceMapping{
			PathOnHost: device, PathInContainer: device, CgroupPermissions: "rwm",
		})
	}

	hostConfig.Binds = append(hostConfig.Binds, c.Volumes...)
	// Volume mounts. A volume named twice brings its control socket only once.
	for _, vol := range c.PersistentVolumes {
		for _, bind := range volumeBinds(vol) {
			if !slices.Contains(hostConfig.Binds, bind) {
				hostConfig.Binds = append(hostConfig.Binds, bind)
			}
		}
	}
	if name, _, ok := runtimeconfig.SealOwner(cfg); ok && name == c.Name {
		hostConfig.Binds = append(hostConfig.Binds, boot.SealRegisterPath+":"+boot.SealRegisterPath)
	}

	// GPU configuration
	if err := configureGPUs(c.GPUs, hostConfig); err != nil {
		return nil, nil, nil, err
	}

	// The holder's supervisor serves only the processes it can see.
	hostConfig.PidMode = container.PidMode(hostConfig.NetworkMode)
	if !c.CVMAdmin {
		profile, err := seccompProfile(c.Name)
		if err != nil {
			return nil, nil, nil, err
		}
		hostConfig.SecurityOpt = append(hostConfig.SecurityOpt, "seccomp="+profile)
	}
	return containerConfig, hostConfig, links, nil
}

func volumeBinds(vol string) []string {
	source, target, _ := strings.Cut(vol, ":")
	control := boot.VolumeControlDir + "/" + source
	return []string{
		boot.VolumeDataDir + "/" + source + ":" + target + ":rslave",
		control + ":" + control + ":ro",
	}
}

// dockerConfigDir is where tinfoil-boot writes registry credentials. It is a
// variable only so tests can point it at a temporary directory.
var dockerConfigDir = boot.DockerConfigDir

// registryAuth returns the encoded RegistryAuth header for imageName from the
// Docker config file tinfoil-boot writes, or "" when no credential applies.
// tinfoil-boot runs in a separate process, so the path is fixed here rather
// than resolved from DOCKER_CONFIG.
func registryAuth(imageName string) string {
	named, err := reference.ParseNormalizedNamed(imageName)
	if err != nil {
		return ""
	}
	cfg, err := dockerconfig.Load(dockerConfigDir)
	if err != nil {
		log.Printf("Warning: failed to load registry auth from %s: %v", dockerConfigDir, err)
		return ""
	}
	auth, err := cfg.GetAuthConfig(reference.Domain(named))
	if err != nil || auth.Username == "" {
		return ""
	}
	encoded, _ := json.Marshal(auth)
	return base64.URLEncoding.EncodeToString(encoded)
}

// imagePulls holds the pulls of the images a launch needs. Each distinct
// image is pulled once, and one image at a time, in the order the containers
// list them. Docker extracts a layer again for every concurrent pull that
// needs it, so containers that start together on one image, or on images that
// share layers, would each hold a copy of those layers on the RAM disk until
// their pull ends.
type imagePulls struct {
	byImage map[string]*imagePull
}

type imagePull struct {
	image string
	done  chan struct{}
	err   error
}

// pullImagesInOrder starts pulling images and returns at once.
func pullImagesInOrder(ctx context.Context, images []string, pull func(ctx context.Context, image string) error) *imagePulls {
	pulls := &imagePulls{byImage: map[string]*imagePull{}}
	var order []*imagePull
	for _, image := range images {
		if _, queued := pulls.byImage[image]; queued {
			continue
		}
		p := &imagePull{image: image, done: make(chan struct{})}
		pulls.byImage[image] = p
		order = append(order, p)
	}
	go func() {
		for _, p := range order {
			p.err = pull(ctx, p.image)
			close(p.done)
		}
	}()
	return pulls
}

// Wait returns the result of image's pull once it has ended.
func (p *imagePulls) Wait(ctx context.Context, image string) error {
	pull, queued := p.byImage[image]
	if !queued {
		return fmt.Errorf("image %s was not queued for pulling", image)
	}
	select {
	case <-pull.done:
		return pull.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pullImage pulls an image using the Docker SDK with auth from the boot-written Docker config
func pullImage(ctx context.Context, cli *client.Client, imageName string) error {
	auth, err := imagePullRegistryAuth(ctx, imageName)
	if err != nil {
		return fmt.Errorf("registry authentication: %w", err)
	}
	opts := client.ImagePullOptions{RegistryAuth: auth}

	reader, err := cli.ImagePull(ctx, imageName, opts)
	if err != nil {
		return fmt.Errorf("docker pull: %w", err)
	}
	defer reader.Close()

	// The pull response is a stream of JSON messages. Errors during the pull
	// (network failures, disk full, etc.) are reported inside the JSON stream,
	// NOT as Go errors. We must decode and check each message.
	decoder := json.NewDecoder(reader)
	for {
		var msg struct {
			Error string `json:"error"`
		}
		if err := decoder.Decode(&msg); err != nil {
			if err == io.EOF {
				break
			}
			return fmt.Errorf("failed to read pull response: %w", err)
		}
		if msg.Error != "" {
			return fmt.Errorf("docker pull failed: %s", msg.Error)
		}
	}
	inspect, err := cli.ImageInspect(ctx, imageName)
	if err != nil {
		return fmt.Errorf("inspect pulled image: %w", err)
	}
	if err := verifyPulledImageDigest(imageName, inspect.RepoDigests); err != nil {
		return err
	}
	return nil
}

func imagePullRegistryAuth(ctx context.Context, imageName string) (string, error) {
	named, err := reference.ParseNormalizedNamed(imageName)
	if err != nil {
		return "", fmt.Errorf("invalid image reference")
	}
	if !ecrregistry.IsRegistryHost(reference.Domain(named)) {
		return registryAuth(imageName), nil
	}
	config, err := ecrregistry.Load(filepath.Join(dockerConfigDir, ecrregistry.ConfigFileName))
	if err != nil {
		return "", err
	}
	if config == nil || reference.Domain(named) != config.Host {
		return registryAuth(imageName), nil
	}
	auth, err := config.Fetch(ctx, http.DefaultTransport)
	if err != nil {
		return "", err
	}
	encoded, err := json.Marshal(struct {
		Username      string `json:"username"`
		Password      string `json:"password"`
		ServerAddress string `json:"serveraddress"`
	}{auth.Username, auth.Password, auth.Host})
	if err != nil {
		return "", fmt.Errorf("encoding registry authentication")
	}
	return base64.URLEncoding.EncodeToString(encoded), nil
}

func verifyPulledImageDigest(imageName string, repoDigests []string) error {
	named, err := reference.ParseNormalizedNamed(imageName)
	if err != nil {
		return fmt.Errorf("invalid image reference %q: %w", imageName, err)
	}
	expected, ok := named.(reference.Digested)
	if !ok {
		return fmt.Errorf("image reference %q does not contain a digest", imageName)
	}
	for _, repoDigest := range repoDigests {
		actualNamed, err := reference.ParseNormalizedNamed(repoDigest)
		if err != nil {
			continue
		}
		actual, ok := actualNamed.(reference.Digested)
		if ok && actual.Digest() == expected.Digest() {
			return nil
		}
	}
	return fmt.Errorf("pulled image does not advertise requested digest %s", expected.Digest())
}

func containerMemoryBytes(c *Container, cfg *Config) int64 {
	if c.Memory != "" {
		if mem, err := units.RAMInBytes(c.Memory); err == nil {
			return mem
		}
	}
	if cfg != nil && cfg.Memory > 0 {
		return int64(cfg.Memory) * 1024 * 1024
	}
	return 0
}

// buildEnv combines external-config environment entries with resolved secret values.
func buildEnv(envItems []interface{}, secrets []string, extConfig *shimconfig.ExternalConfig, secretValues secretstore.Store) []string {
	var env []string

	// Process env items
	for _, item := range envItems {
		switch v := item.(type) {
		case string:
			// String entry: lookup from external-config env section
			if extConfig != nil && extConfig.Env != nil {
				if val, ok := extConfig.Env[v]; ok {
					env = append(env, v+"="+val)
				} else {
					log.Printf("Warning: env key %s not found in external config", v)
				}
			} else {
				log.Printf("Warning: env key %s not found (no external config)", v)
			}
		case map[string]interface{}:
			// Map entry: hardcoded value
			for k, val := range v {
				env = append(env, k+"="+fmt.Sprint(val))
			}
		}
	}

	// Process secrets resolved by tinfoil-boot and held by tinfoil-containers.
	for _, key := range secrets {
		if v := secretValues[key]; v != "" {
			env = append(env, key+"="+v)
		} else {
			log.Printf("Warning: secret key %s not found in secret store", key)
		}
	}

	return env
}

func parseDuration(s string) time.Duration {
	if s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		log.Printf("Warning: invalid duration %q: %v", s, err)
	}
	return d
}
