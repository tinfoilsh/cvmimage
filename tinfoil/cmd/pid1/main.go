package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"tinfoil/internal/boot"
	"tinfoil/internal/pid1/hardening"
	pidruntime "tinfoil/internal/pid1/runtime"
	"tinfoil/internal/pid1/supervisor"
	"tinfoil/internal/runtimeconfig"
	"tinfoil/internal/secretstore"
)

const (
	containerdReadyLimit = 30 * time.Second
	dockerReadyLimit     = 60 * time.Second
	oneShotStopGrace     = 2 * time.Second
	serviceTermGrace     = 10 * time.Second
	serviceKillGrace     = 5 * time.Second

	containerdName   = "containerd"
	dockerName       = "dockerd"
	containersName   = "tinfoil-containers"
	shimName         = "tinfoil-shim"
	egressName       = "tinfoil-egress"
	timeName         = "tinfoil-time"
	volumesName      = "tinfoil-volume"
	containerdSocket = "/run/containerd/containerd.sock"
	dockerSocket     = "/run/docker.sock"
	readyPath        = "/run/tinfoil-pid1.ready"
	selfExecPath     = "/proc/self/exe"
	pid1Env          = "TINFOIL_PID1"
	pid1EnvValue     = "tinfoil-pid1"
	kmsgInfoPrefix   = "<6>"
)

var consoleMu sync.Mutex

func main() {
	log.SetFlags(0)
	if len(os.Args) > 1 && os.Args[1] == "--exec-service" {
		if err := execService(os.Args[2:], hardening.ApplyService, syscall.Exec); err != nil {
			fmt.Fprintf(os.Stderr, "tinfoil-pid1: exec-service: %v\n", err)
			os.Exit(127)
		}
		panic("syscall.Exec returned without an error")
	}
	runPID1()
}

func runPID1() {
	_ = os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	_ = os.Setenv(pid1Env, pid1EnvValue)
	if os.Getpid() != 1 {
		initLogf("warning: running with pid %d, expected pid 1", os.Getpid())
	}

	// This signal-notified context owns both startup and supervision. Narrow
	// readiness checks apply their own operation-specific timeouts.
	parent, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if resetErr := shutdownGuest(parent, run(parent), func() error { return powerOff(defaultPowerOffOps()) }); resetErr != nil {
		initLogf("reset failed: %v; parking", resetErr)
	}
	for {
		time.Sleep(time.Hour)
	}
}

// shutdownGuest resets the guest once shutdown is requested, whether the
// lifecycle ended cleanly or failed. A failure normally returns only after
// the status shim served it until a shutdown request. If no status shim could
// run, the guest still waits for SIGTERM; the host kills it at its own
// deadline.
func shutdownGuest(shutdown context.Context, failure error, reset func() error) error {
	if failure != nil {
		if shutdown.Err() == nil {
			initLogf("fatal after cleanup: %v; waiting for a shutdown request", failure)
			<-shutdown.Done()
		} else {
			initLogf("lifecycle failed: %v", failure)
		}
	}
	// Images without ACPI S5 cannot power off; a reset reaches the host
	// on every image, and the host runs QEMU with -no-reboot so it exits.
	initLogf("shutdown complete; resetting")
	return reset()
}

type serviceControl interface {
	Start(context.Context, supervisor.Service) error
	Drain([][]string, time.Duration, time.Duration) error
}

type consoleControl interface {
	stop(time.Duration, time.Duration) error
}

type lifecycleDeps struct {
	services         serviceControl
	startConsole     func(context.Context) (consoleControl, error)
	oneShot          func(context.Context, supervisor.Command) error
	nvidia           func(context.Context) error
	lockModules      func() error
	debugFailure     func(context.Context, error)
	reportFailure    func(context.Context, error) error
	setupFS          func(pidruntime.LogFunc) error
	cpuFeatures      func(pidruntime.LogFunc) error
	sysctls          func(pidruntime.LogFunc) error
	ramdisk          func(pidruntime.LogFunc) error
	localAttestation func() (*os.File, error)
	shimListener     *os.File
	limits           func() error
	syslog           func(context.Context)
	exists           func(string) (bool, error)
	measuredConfig   func() (*runtimeconfig.Config, error)
	term             time.Duration
	kill             time.Duration
}

func run(parent context.Context) (result error) {
	shimListener, err := newShimListener(boot.ShimListenPort)
	if err != nil {
		return fmt.Errorf("shim listener: %w", err)
	}
	defer shimListener.Close()
	readiness := newReadiness(requiredServiceNames(), setReady)
	manager := supervisor.NewManager(initLogf)
	services := supervisor.New(parent, manager, supervisor.Config{Observe: readiness.Update})
	deps := lifecycleDeps{
		services: services,
		startConsole: func(ctx context.Context) (consoleControl, error) {
			return startDebugConsole(ctx, manager)
		},
		oneShot: func(ctx context.Context, command supervisor.Command) error {
			return runOneShot(ctx, manager, command, oneShotStopGrace)
		},
		nvidia:           func(ctx context.Context) error { return initializeGPU(ctx, manager, services) },
		debugFailure:     parkDebugFailure,
		measuredConfig:   readMeasuredConfig,
		lockModules:      hardening.LockKernelModules,
		setupFS:          pidruntime.SetupFilesystems,
		cpuFeatures:      pidruntime.RequireCPUFeatures,
		sysctls:          pidruntime.ApplySysctls,
		ramdisk:          pidruntime.SetupRamdisk,
		localAttestation: func() (*os.File, error) { return newLocalAttestationSocket(boot.AttestationSocket) },
		shimListener:     shimListener,
		limits:           hardening.ApplyRuntimeLimits,
		syslog:           startOptionalSyslogSink,
		exists:           pathExists,
		term:             serviceTermGrace,
		kill:             serviceKillGrace,
	}
	deps.reportFailure = func(ctx context.Context, failure error) error {
		return reportFailure(ctx, manager, failure, shimListener)
	}
	return runLifecycle(parent, deps, readiness)
}

// reportFailure seals the boot failure once every state writer has stopped and
// serves it read-only until shutdown. No attestation listener is passed: the
// workloads are gone, so only the host polls this shim over TLS.
func reportFailure(ctx context.Context, manager *supervisor.Manager, failure error, shimListener *os.File) error {
	initLogf("boot failed: %v; retaining boot status after cleanup", failure)
	if err := boot.CompleteFailure(failure.Error()); err != nil {
		return fmt.Errorf("sealing boot failure: %w", err)
	}
	return serveBootFailure(ctx, supervisor.New(ctx, manager, supervisor.Config{}), nil, shimListener, serviceTermGrace, serviceKillGrace)
}

// serveBootFailure runs the status-only shim under its own supervisor so
// workload cleanup cannot stop the terminal status endpoint, and parks until
// shutdown. It never publishes readiness or starts workloads.
func serveBootFailure(
	parent context.Context,
	services serviceControl,
	attestationSocket *os.File,
	shimListener *os.File,
	term, kill time.Duration,
) (result error) {
	defer func() {
		drainErr := services.Drain([][]string{{shimName}}, term, kill)
		if parent.Err() != nil {
			result = drainErr
		} else {
			result = errors.Join(result, drainErr)
		}
	}()
	if err := services.Start(parent, shimService(attestationSocket, shimListener, true)); err != nil {
		return err
	}
	<-parent.Done()
	return nil
}

func runLifecycle(parent context.Context, deps lifecycleDeps, readiness *readinessState) (result error) {
	var console consoleControl
	var localAttestationSocket *os.File
	defer func() {
		if localAttestationSocket != nil {
			localAttestationSocket.Close()
		}
		if console != nil {
			result = errors.Join(result, console.stop(deps.term, deps.kill))
		}
	}()
	bootCtx := parent
	runtimeCtx, cancelRuntime := context.WithCancel(parent)
	// Registered first so it runs last (LIFO): on failure the debug console
	// parks only after the terminal status shim is already up.
	defer func() {
		if result != nil && console != nil && deps.debugFailure != nil {
			deps.debugFailure(parent, result)
		}
	}()
	defer func() {
		readiness.FailClosed()
		cancelRuntime()
		if localAttestationSocket != nil {
			// Close before draining so the drained shim's inherited copy is the
			// last reference and before the failure reporter rebinds the path.
			localAttestationSocket.Close()
			localAttestationSocket = nil
		}
		drainErr := deps.services.Drain(shutdownGroups(), deps.term, deps.kill)
		if parent.Err() != nil {
			result = drainErr
		} else {
			result = errors.Join(result, drainErr)
		}
		// Only restart the status endpoint once every old state writer and
		// workload has stopped. Normal shutdown must not start new services.
		if result != nil && drainErr == nil && parent.Err() == nil && deps.reportFailure != nil {
			result = errors.Join(result, deps.reportFailure(parent, result))
		}
	}()

	initLogf("starting CPU lifecycle")
	if err := deps.setupFS(initLogf); err != nil {
		return fmt.Errorf("runtime filesystems: %w", err)
	}
	if err := deps.cpuFeatures(initLogf); err != nil {
		return fmt.Errorf("CPU features: %w", err)
	}
	var err error
	console, err = deps.startConsole(parent)
	if err != nil {
		return fmt.Errorf("start debug console: %w", err)
	}
	if err := deps.sysctls(initLogf); err != nil {
		return fmt.Errorf("runtime sysctls: %w", err)
	}
	if err := deps.ramdisk(initLogf); err != nil {
		return fmt.Errorf("runtime ramdisk: %w", err)
	}
	if err := deps.limits(); err != nil {
		return fmt.Errorf("runtime limits: %w", err)
	}
	secretHandoff, err := secretstore.NewHandoffFile()
	if err != nil {
		return err
	}
	defer secretHandoff.Close()
	if err := deps.nvidia(bootCtx); err != nil {
		return err
	}
	if err := deps.lockModules(); err != nil {
		return fmt.Errorf("lock kernel modules: %w", err)
	}
	deps.syslog(runtimeCtx)

	if err := deps.services.Start(bootCtx, supervisor.Service{
		Name: egressName, Restart: true,
		Command: hardenedCommand(hardening.ServiceEgress, boot.EgressBinary),
		PIDFile: boot.EgressPIDPath,
	}); err != nil {
		return err
	}
	if err := deps.services.Start(bootCtx, supervisor.Service{
		Name: containerdName, Required: true, Restart: true,
		Command: hardenedCommand(hardening.ServiceContainerd, "/usr/bin/containerd"),
		Ready:   endpointReady("unix", containerdSocket, containerdReadyLimit),
	}); err != nil {
		return err
	}
	if err := deps.services.Start(bootCtx, supervisor.Service{
		Name: dockerName, Required: true, Restart: true,
		Command: withEgressProxy(hardenedCommand(hardening.ServiceDocker, "/usr/bin/dockerd",
			"-H", "unix://"+dockerSocket, "--containerd="+containerdSocket)),
		Ready: endpointReady("unix", dockerSocket, dockerReadyLimit),
	}); err != nil {
		return err
	}
	// The shim intentionally starts in its ephemeral boot-status phase before
	// provisioning, then upgrades in place as boot publishes private artifacts.
	localAttestationSocket, err = deps.localAttestation()
	if err != nil {
		return fmt.Errorf("local attestation socket: %w", err)
	}
	if err := deps.services.Start(bootCtx, shimService(localAttestationSocket, deps.shimListener, false)); err != nil {
		return err
	}
	bootCommand := hardenedCommand(hardening.ServiceBoot, boot.BootBinary)
	bootCommand = withSecretHandoff(bootCommand, secretHandoff)
	if err := deps.oneShot(bootCtx, bootCommand); err != nil {
		return err
	}
	config, err := deps.measuredConfig()
	if err != nil {
		return err
	}
	if err := startVolumeWorkers(bootCtx, deps, config); err != nil {
		return fmt.Errorf("storage volumes: %w", err)
	}
	if err := ownSealRegister(config); err != nil {
		return fmt.Errorf("seal register: %w", err)
	}
	containersCommand := hardenedCommand(hardening.ServiceContainers, boot.ContainersBinary)
	containersCommand = withSecretHandoff(containersCommand, secretHandoff)
	if err := deps.services.Start(bootCtx, supervisor.Service{
		Name: containersName, Required: true, Restart: true,
		Command: containersCommand,
		Ready:   fileReady(boot.ContainersReadyPath),
	}); err != nil {
		return err
	}
	if err := deps.services.Start(bootCtx, supervisor.Service{
		Name: timeName, Restart: true,
		Command: hardenedCommand(hardening.ServiceTime, boot.TimeBinary),
	}); err != nil {
		return err
	}

	if err := readiness.Publish(); err != nil {
		return fmt.Errorf("publishing readiness: %w", err)
	}
	initLogf("boot complete")
	<-parent.Done()
	initLogf("shutdown requested")
	return nil
}

func withSecretHandoff(command supervisor.Command, handoff *os.File) supervisor.Command {
	childFD := command.AddExtraFile(handoff)
	command.Args = append(command.Args, fmt.Sprintf("--secrets-fd=%d", childFD))
	return command
}

// withEgressProxy sends a daemon's HTTP connections, image pulls among them, through the relay.
func withEgressProxy(command supervisor.Command) supervisor.Command {
	proxy := "http://" + boot.EgressProxyAddress
	command.Env = append(command.Env, "HTTPS_PROXY="+proxy, "HTTP_PROXY="+proxy)
	return command
}

// shimService builds the shim service spec shared by normal boot and the
// post-failure status reporter. statusOnly sets the shim's --status-only flag.
// PID 1 holds the listener, so there is no readiness to probe.
func shimService(attestationSocket, listener *os.File, statusOnly bool) supervisor.Service {
	shimCommand := hardenedCommand(hardening.ServiceShim, boot.ShimBinary)
	if attestationSocket != nil {
		shimFD := shimCommand.AddExtraFile(attestationSocket)
		shimCommand.Args = append(shimCommand.Args, fmt.Sprintf("--attestation-fd=%d", shimFD))
	}
	if listener != nil {
		listenerFD := shimCommand.AddExtraFile(listener)
		shimCommand.Args = append(shimCommand.Args, fmt.Sprintf("--listen-fd=%d", listenerFD))
	}
	if statusOnly {
		shimCommand.Args = append(shimCommand.Args, "--status-only")
	}
	return supervisor.Service{
		Name: shimName, Required: true, Restart: true,
		DrainUntilExit: true,
		Command:        shimCommand,
		PIDFile:        boot.ShimPIDPath,
	}
}

// readMeasuredConfig reads the config tinfoil-boot verified against the hash on
// the kernel command line and wrote to the public ramdisk. That write is part of
// the boot one-shot, which is what makes it readable here: volume workers start
// immediately after it and well before the containers binary, which reads the
// same file for the same reason.
func readMeasuredConfig() (*runtimeconfig.Config, error) {
	verified, err := os.ReadFile(boot.ConfigPath)
	if err != nil {
		return nil, err
	}
	config, _, err := runtimeconfig.DecodeMeasured(verified)
	return config, err
}

func startVolumeWorkers(ctx context.Context, deps lifecycleDeps, config *runtimeconfig.Config) error {
	if config == nil {
		return nil
	}
	for index, volume := range config.Volumes {
		if volume.KeySecret != "" {
			continue // Boot has already mounted this volume.
		}
		args := []string{
			"--models=" + strconv.Itoa(len(config.Models)),
			"--index=" + strconv.Itoa(index),
			"--name=" + volume.Name,
			fmt.Sprintf("--exec=%t", volume.Exec),
			"--owner=" + volume.Owner,
		}
		for _, overlay := range volume.Overlays {
			args = append(args, "--overlay="+overlay.Model+":"+overlay.Source+":"+overlay.Target)
		}
		command := hardenedCommand(hardening.ServiceVolumes, boot.VolumeWorkerBinary, args...)
		command.Name = volumesName + "-" + volume.Name
		if err := deps.services.Start(ctx, supervisor.Service{
			Name:    command.Name,
			Command: command,
			Ready:   fileReady(filepath.Join(boot.VolumeControlDir, volume.Name, boot.VolumeSocketName)),
		}); err != nil {
			return err
		}
	}
	return nil
}

func ownSealRegister(config *runtimeconfig.Config) error {
	_, owner, ok := runtimeconfig.SealOwner(config)
	if !ok {
		return nil
	}
	return os.Chown(boot.SealRegisterPath, owner, -1)
}

func requiredServiceNames() []string {
	return []string{containerdName, dockerName, containersName, shimName}
}

func shutdownGroups() [][]string {
	return [][]string{
		{shimName},
		{containersName},
		{egressName},
		gpuServiceNames(),
		{dockerName},
		{containerdName},
	}
}

func command(name, path string, args ...string) supervisor.Command {
	return supervisor.Command{Name: name, Path: path, Args: args, Env: childEnv(), Dir: "/"}
}

func hardenedCommand(policy hardening.Service, path string, args ...string) supervisor.Command {
	wrapperArgs := []string{"--exec-service", string(policy), "--", path}
	wrapperArgs = append(wrapperArgs, args...)
	return command(string(policy), selfExecPath, wrapperArgs...)
}

func execService(
	args []string,
	apply func(hardening.Service) error,
	execFn func(string, []string, []string) error,
) error {
	// Mount namespaces belong to the calling OS thread. Keep this self-exec
	// child pinned from before policy application through the final exec so
	// every later hardening step and the service inherit the restricted view.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if len(args) < 3 || args[1] != "--" {
		return errors.New("usage: --exec-service <policy> -- <path> [args...]")
	}
	policy := hardening.Service(args[0])
	var controller *os.File
	if policy == hardening.ServiceEgress {
		var err error
		controller, err = os.OpenFile(boot.InetBrokerDevice, os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("open %s: %w", boot.InetBrokerDevice, err)
		}
		defer controller.Close()
	}
	if err := apply(policy); err != nil {
		return fmt.Errorf("apply %s policy: %w", policy, err)
	}
	target := args[2]
	argv := args[2:]
	if controller != nil {
		fd := int(controller.Fd())
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
			return err
		}
		argv = append(argv, "--"+boot.InetBrokerFlag+"="+strconv.Itoa(fd))
	}
	if err := execFn(target, argv, childEnv()); err != nil {
		return fmt.Errorf("exec %s: %w", target, err)
	}
	return nil
}

func runOneShot(ctx context.Context, manager *supervisor.Manager, cmd supervisor.Command, grace time.Duration) error {
	process, err := manager.Start(cmd)
	if err != nil {
		return err
	}
	exit, waitErr := process.Wait(ctx)
	if waitErr == nil {
		return errors.Join(
			annotateOneShotFailure(cmd.Name, exit.Err(), boot.Load),
			process.Stop(0, grace),
		)
	}
	cleanupErr := process.Stop(grace, grace)
	cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), grace)
	_, directWaitErr := process.Wait(cleanupCtx)
	cancelCleanup()
	return fmt.Errorf("%s interrupted: %w", cmd.Name, errors.Join(waitErr, cleanupErr, directWaitErr))
}

func annotateOneShotFailure(
	commandName string,
	failure error,
	loadState func() (*boot.State, error),
) error {
	if failure == nil || commandName != string(hardening.ServiceBoot) {
		return failure
	}
	state, err := loadState()
	if err != nil {
		return failure
	}
	summary, ok := state.FailureSummary()
	if !ok {
		return failure
	}
	return fmt.Errorf("%w; %s", failure, summary)
}

func endpointReady(network, address string, limit time.Duration) func(context.Context) error {
	return func(parent context.Context) error {
		ctx, cancel := context.WithTimeout(parent, limit)
		defer cancel()
		return waitForReadiness(ctx, func(ctx context.Context) error {
			connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err == nil {
				_ = connection.Close()
			}
			return err
		})
	}
}

func fileReady(path string) func(context.Context) error {
	return func(parent context.Context) error {
		return waitForReadiness(parent, func(context.Context) error {
			_, err := os.Stat(path)
			return err
		})
	}
}

func waitForReadiness(ctx context.Context, probe func(context.Context) error) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		probeCtx, probeCancel := context.WithTimeout(ctx, time.Second)
		lastErr = probe(probeCtx)
		probeCancel()
		if lastErr == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last probe: %v)", ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

func pathExists(path string) (bool, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
}

func childEnv() []string {
	env := make([]string, 0, len(os.Environ())+3)
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if key != "PATH" && key != pid1Env && key != "DOCKER_HOST" {
			env = append(env, entry)
		}
	}
	return append(env,
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		pid1Env+"="+pid1EnvValue,
		"DOCKER_HOST=unix://"+dockerSocket,
	)
}

type readinessState struct {
	mu        sync.Mutex
	required  map[string]bool
	published bool
	failed    bool
	set       func(bool) error
}

func newReadiness(required []string, set func(bool) error) *readinessState {
	state := &readinessState{required: map[string]bool{}, set: set}
	for _, name := range required {
		state.required[name] = false
	}
	return state
}

func (r *readinessState) Update(state supervisor.State) {
	if !state.Required {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, expected := r.required[state.Name]; !expected || r.failed {
		return
	}
	r.required[state.Name] = state.Ready
	if r.published {
		if err := r.set(r.allReadyLocked()); err != nil {
			initLogf("setting readiness: %v", err)
		}
	}
}

func (r *readinessState) Publish() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.published = true
	if err := r.set(!r.failed && r.allReadyLocked()); err != nil {
		return err
	}
	return nil
}

func (r *readinessState) FailClosed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = true
	if err := r.set(false); err != nil {
		initLogf("clearing readiness: %v", err)
	}
}

func (r *readinessState) allReadyLocked() bool {
	for _, ready := range r.required {
		if !ready {
			return false
		}
	}
	return true
}

func setReady(ready bool) error {
	if !ready {
		if err := os.Remove(readyPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return os.WriteFile(readyPath, []byte("ready\n"), 0644)
}

func startOptionalSyslogSink(ctx context.Context) {
	const path = "/dev/log"
	if _, err := os.Lstat(path); err == nil {
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		initLogf("warning: checking %s: %v", path, err)
		return
	}
	connection, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		initLogf("warning: starting syslog sink: %v", err)
		return
	}
	if err := os.Chmod(path, 0666); err != nil {
		_ = connection.Close()
		initLogf("warning: chmod syslog sink: %v", err)
		return
	}
	go func() {
		<-ctx.Done()
		_ = connection.Close()
	}()
	go func() {
		defer os.Remove(path)
		buffer := make([]byte, 8192)
		for {
			count, _, err := connection.ReadFromUnix(buffer)
			if err != nil {
				if ctx.Err() == nil {
					initLogf("syslog sink: %v", err)
				}
				return
			}
			if message := sanitizeSyslogMessage(string(buffer[:count])); message != "" {
				initLogf("syslog: %s", message)
			}
		}
	}()
}

func sanitizeSyslogMessage(message string) string {
	message = strings.Trim(message, "\x00\r\n\t ")
	message = strings.ReplaceAll(message, "\n", `\n`)
	message = strings.ReplaceAll(message, "\r", `\r`)
	if len(message) > 512 {
		message = message[:512] + "...<truncated>"
	}
	return message
}

func initLogf(format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	consoleMu.Lock()
	defer consoleMu.Unlock()
	log.Print("tinfoil-pid1: " + message)
	file, err := os.OpenFile("/dev/kmsg", os.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err == nil {
		_, _ = fmt.Fprintf(file, kmsgInfoPrefix+"tinfoil-pid1: %s\n", message)
		_ = file.Close()
	}
}
