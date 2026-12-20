package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"tinfoil/internal/boot"
	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/containernet"
	"tinfoil/internal/containers"
	"tinfoil/internal/egress"
	"tinfoil/internal/runtimeconfig"
	"tinfoil/internal/secretstore"
)

const bootPath = "/v1/boot"

// The lifecycle socket takes one datagram holding an operation byte and answers with a status, like a volume's control socket.
const (
	lifecycleRequestTimeout = 5 * time.Second
	opShutdown              = 's'
	statusOK                = "ok"
	statusRejected          = "rejected"
	statusFailed            = "failed"
)

type manager struct {
	bootMu         sync.Mutex
	ctx            context.Context
	debug          bool
	verifiedConfig []byte
	secrets        secretstore.Store
}

type invocation struct {
	secretsFD int
}

type errorResponse struct {
	Error string `json:"error"`
}

func main() {
	log.SetFlags(0)
	invocation, err := parseInvocation(os.Args)
	if err != nil {
		log.Fatalf("tinfoil-containers: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, invocation); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatalf("tinfoil-containers: %v", err)
	}
}

func parseInvocation(args []string) (invocation, error) {
	if len(args) == 0 {
		return invocation{}, fmt.Errorf("missing argv[0]")
	}
	var parsed invocation
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.IntVar(&parsed.secretsFD, "secrets-fd", -1, "sealed container-secret handoff descriptor")
	if err := flags.Parse(args[1:]); err != nil {
		return invocation{}, err
	}
	if flags.NArg() != 0 {
		return invocation{}, fmt.Errorf("unexpected arguments: %v", flags.Args())
	}
	return parsed, nil
}

func run(ctx context.Context, invocation invocation) error {
	if invocation.secretsFD < 0 {
		return fmt.Errorf("container-secret handoff descriptor is required")
	}
	verifiedConfig, err := os.ReadFile(boot.ConfigPath)
	if err != nil {
		return fmt.Errorf("reading verified config: %w", err)
	}
	config, debug, err := runtimeconfig.DecodeMeasured(verifiedConfig)
	if err != nil {
		return err
	}
	secretHandoff := os.NewFile(uintptr(invocation.secretsFD), "tinfoil-container-secrets")
	secrets, err := secretstore.ReadHandoff(
		secretHandoff,
		secretstore.ConfigDigest(verifiedConfig),
		secretstore.WorkloadReferences(config),
	)
	if err != nil {
		return err
	}
	if err := secretHandoff.Close(); err != nil {
		return fmt.Errorf("closing container-secret handoff: %w", err)
	}
	if err := os.MkdirAll(boot.LifecycleSocketDir, 0o700); err != nil {
		return err
	}
	lifecycle, err := listenSocket("unixpacket", boot.LifecycleSocket)
	if err != nil {
		return err
	}
	defer lifecycle.Close()
	go serveLifecycle(lifecycle)
	runtimeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	egress.Install()
	installed, err := loadRuntimeConfig(boot.RuntimeConfigPath, debug)
	if err != nil {
		return fmt.Errorf("reading installed config: %w", err)
	}
	go containers.KeepRelayRegistered(runtimeCtx, installed)
	manager := &manager{
		ctx:            runtimeCtx,
		debug:          debug,
		verifiedConfig: verifiedConfig,
		secrets:        secrets,
	}

	var listener net.Listener
	if debug {
		var err error
		listener, err = listenSocket("unix", boot.ContainersSocket)
		if err != nil {
			return err
		}
		defer listener.Close()
		defer os.Remove(boot.ContainersSocket)
	}

	_ = os.Remove(boot.ContainersReadyPath)
	if _, err := os.Stat(boot.RuntimeBootedPath); errors.Is(err, os.ErrNotExist) {
		if err := manager.boot(nil); err != nil {
			return err
		}
		if err := atomicWrite(boot.RuntimeBootedPath, []byte("booted\n"), 0o600); err != nil {
			return fmt.Errorf("recording runtime boot: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("checking runtime boot marker: %w", err)
	}
	if err := atomicWrite(boot.ContainersReadyPath, []byte("ready\n"), 0o600); err != nil {
		return fmt.Errorf("publishing readiness: %w", err)
	}

	statusDone := make(chan error, 1)
	go func() { statusDone <- containers.RunStatusPublisher(runtimeCtx) }()
	if !debug {
		return <-statusDone
	}

	mux := http.NewServeMux()
	mux.HandleFunc(bootPath, manager.handleBoot)
	httpServer := &http.Server{Handler: mux}
	go func() {
		<-runtimeCtx.Done()
		_ = httpServer.Shutdown(context.Background())
	}()
	log.Printf("tinfoil-containers: debug API listening on %s", boot.ContainersSocket)
	serveErr := httpServer.Serve(listener)
	if errors.Is(serveErr, http.ErrServerClosed) {
		serveErr = nil
	}
	cancel()
	return errors.Join(serveErr, <-statusDone)
}

func listenSocket(network, path string) (net.Listener, error) {
	_ = os.Remove(path)
	listener, err := net.Listen(network, path)
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		listener.Close()
		return nil, err
	}
	return listener, nil
}

func (m *manager) handleBoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	override, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := m.boot(override); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := containers.PublishStatus(m.ctx); err != nil {
		log.Printf("container status publish failed after debug boot: %v", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

func serveLifecycle(listener net.Listener) {
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		_ = connection.SetDeadline(time.Now().Add(lifecycleRequestTimeout))
		_, _ = connection.Write([]byte(handleLifecycle(connection)))
		connection.Close()
	}
}

func handleLifecycle(connection net.Conn) string {
	var request [2]byte
	if n, err := connection.Read(request[:]); err != nil || n != 1 || request[0] != opShutdown {
		return statusRejected
	}
	if err := syscall.Kill(1, syscall.SIGTERM); err != nil {
		log.Printf("tinfoil-containers: shutting down for a CVM administrator: %v", err)
		return statusFailed
	}
	log.Print("tinfoil-containers: a CVM administrator requested shutdown")
	return statusOK
}

func (m *manager) boot(override []byte) (result error) {
	m.bootMu.Lock()
	defer m.bootMu.Unlock()

	source := override
	if len(source) == 0 {
		source = m.verifiedConfig
	}
	config, err := runtimeconfig.Decode(source, m.debug)
	if err != nil {
		return err
	}
	externalData, err := os.ReadFile(boot.ExternalConfigPath)
	if err != nil {
		return fmt.Errorf("reading external config: %w", err)
	}
	external, err := shimconfig.DecodeExternal(externalData)
	if err != nil {
		return err
	}
	secretValues := m.secrets
	if m.debug {
		// Debug users may request any customer-supplied external secret.
		secretValues = make(secretstore.Store, len(external.Secrets))
		for name := range external.Secrets {
			if value := external.GetSecret(name); value != "" {
				secretValues[name] = value
			}
		}
	}
	previous, err := loadRuntimeConfig(boot.RuntimeConfigPath, m.debug)
	if err != nil {
		return fmt.Errorf("reading installed config: %w", err)
	}
	preserved := map[string]bool{}
	if previous != nil && runtimeconfig.HasReservedDebugContainer(previous) {
		if !runtimeconfig.HasReservedDebugContainer(config) {
			return errors.New("debug config must retain tinfoil-debug-toolbox")
		}
		preserved[runtimeconfig.ReservedDebugContainerName] = true
		// Every update rebuilds the links, and a kept container cannot be moved onto them.
		for _, declared := range []*runtimeconfig.Config{previous, config} {
			links, err := containernet.Links(declared)
			if err != nil {
				return err
			}
			if _, linked := links[runtimeconfig.ReservedDebugContainerName]; linked {
				return fmt.Errorf("%s has a network link, so it cannot be kept across an update", runtimeconfig.ReservedDebugContainerName)
			}
		}
	}
	frozenEgress, err := freezeFromPIDFile(boot.EgressPIDPath)
	if err != nil {
		return fmt.Errorf("freezing current egress policy: %w", err)
	}
	if frozenEgress != nil {
		defer frozenEgress.close()
	}
	defer func() {
		if frozenEgress != nil {
			if err := restartFrozenFromPIDFile(context.Background(), boot.EgressPIDPath, frozenEgress); err != nil {
				result = errors.Join(result, fmt.Errorf("restoring egress policy service: %w", err))
			}
		}
	}()
	if err := containers.RemoveManagedExcept(m.ctx, previous, preserved); err != nil {
		return err
	}
	if err := writeRuntimeArtifacts(config, source); err != nil {
		return err
	}
	tracker, err := boot.ResumeTracker()
	if err != nil {
		return err
	}
	start := time.Now()
	if err := restartFrozenFromPIDFile(m.ctx, boot.EgressPIDPath, frozenEgress); err != nil {
		tracker.Record(boot.StageFirewall, boot.StatusFailed, time.Since(start), err.Error())
		return fmt.Errorf("restarting egress policy: %w", err)
	}
	frozenEgress = nil
	tracker.Record(boot.StageFirewall, boot.StatusOK, time.Since(start), "")
	if err := containers.LaunchAndWaitHealthyExcept(m.ctx, tracker, config, external, secretValues, m.debug, preserved); err != nil {
		return err
	}
	return restartRuntimeServices(m.ctx)
}

func writeError(w http.ResponseWriter, status int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorResponse{Error: err.Error()})
}
