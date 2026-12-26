package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"log"

	"github.com/mdlayher/vsock"
	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"
	"golang.org/x/time/rate"

	tinfoilattestation "tinfoil/internal/attestation"
	"tinfoil/internal/attestationmaterial"
	"tinfoil/internal/attestedkeys"
	"tinfoil/internal/boot"
	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/egress"
	"tinfoil/internal/key"
	localjwt "tinfoil/internal/key/jwt"
	"tinfoil/internal/key/online"
	tlsutil "tinfoil/internal/tls"
)

var (
	configFile         = flag.String("c", boot.ShimConfigPath, "Path to config file")
	externalConfigFile = flag.String("e", boot.ExternalConfigPath, "Path to external config file")
	attestationFD      = flag.Int("attestation-fd", noAttestationFD, "Inherited attestation Unix listener")
	listenFD           = flag.Int("listen-fd", noListenFD, "Inherited vsock listener for client connections")
	statusOnly         = flag.Bool("status-only", false, "Serve only boot status; never upgrade or write boot state")
)

const (
	shimReadHeaderTimeout = 10 * time.Second
	shimIdleTimeout       = 2 * time.Minute
	noListenFD            = -1
)

func main() {
	flag.Parse()
	log.SetFlags(0)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Start with an ephemeral self-signed cert and a minimal handler that
	// serves only boot-stages. This lets the backend poll boot progress before
	// boot has provisioned the real TLS cert and other artifacts.
	ephemeral, err := generateEphemeralCert()
	if err != nil {
		log.Fatalf("Failed to generate ephemeral cert: %v", err)
	}
	var cert atomic.Pointer[tls.Certificate]
	cert.Store(&ephemeral)

	var handler atomic.Value
	handler.Store(http.HandlerFunc(bootStagesHandler(signalInit).ServeHTTP))

	tlsConfig := &tls.Config{
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return cert.Load(), nil
		},
	}

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", boot.ShimListenPort),
		ReadHeaderTimeout: shimReadHeaderTimeout,
		IdleTimeout:       shimIdleTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if h, ok := handler.Load().(http.Handler); ok {
				h.ServeHTTP(w, r)
			} else {
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}),
		TLSConfig: tlsConfig,
	}

	localListener, err := inheritedAttestationListener(*attestationFD)
	if err != nil {
		log.Fatal(err)
	}
	var publicListener net.Listener
	if *listenFD != noListenFD {
		file := os.NewFile(uintptr(*listenFD), "listener")
		publicListener, err = vsock.FileListener(file)
		file.Close()
		if err != nil {
			log.Fatalf("Opening client listener: %v", err)
		}
	}
	egress.Install()

	if *statusOnly {
		// PID1 sealed the boot failure and restarted the shim solely so the
		// host can read the terminal state. Never write boot state here.
		log.Printf("Starting tinfoil shim (status-only)")
	} else {
		// Wait for boot to provision artifacts, then upgrade to the full handler.
		go upgradeWhenReady(ctx, &handler, &cert)
		log.Printf("Starting tinfoil shim (waiting for boot)")
	}
	if err := serveWithAttestation(ctx, srv, publicListener, localListener); err != nil {
		log.Fatal(err)
	}
}

// bootStagesHandler returns a minimal handler that only serves the
// boot-stages and shutdown endpoints, returning 503 for everything else.
func bootStagesHandler(signalInit func() error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(shutdownPath, pendingShutdownHandler(loadShutdownToken, signalInit))
	mux.HandleFunc("/.well-known/tinfoil-boot-stages", func(w http.ResponseWriter, r *http.Request) {
		state, err := boot.Load()
		if err != nil {
			http.Error(w, "boot state not available", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(state)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeWorkloadUnavailable(w)
	})
	return mux
}

const artifactPollInterval = 1 * time.Second

// upgradeWhenReady advances the public handler through three explicit phases:
// boot stages only, observability only, and finally workload proxying.
func upgradeWhenReady(ctx context.Context, handler *atomic.Value, cert *atomic.Pointer[tls.Certificate]) {
	start := time.Now()
	var privateMaintenance *attestationmaterial.Cache

	err := func() error {
		type configPair struct {
			config   *shimconfig.Config
			external *shimconfig.ExternalConfig
		}
		cfgPair, err := waitForArtifact("Shim config", func() (configPair, error) {
			c, e, err := shimconfig.Load(*configFile, *externalConfigFile)
			return configPair{c, e}, err
		})
		if err != nil {
			return err
		}
		config, externalConfig := cfgPair.config, cfgPair.external
		connectionDrain.Store(config)
		log.Printf("Shim config loaded: upstream-container=%s upstream-port=%d tls-mode=%s paths=%d",
			config.UpstreamContainer, config.UpstreamPort, config.TLSMode, len(config.Paths))

		realCert, err := waitForArtifact("TLS certificate", func() (tls.Certificate, error) {
			return tls.LoadX509KeyPair(boot.TLSCertPath, boot.TLSKeyPath)
		})
		if err != nil {
			return err
		}
		cert.Store(&realCert)

		var collateralCache collateralSource
		if !config.DummyAttestation && externalConfig.Env["DOMAIN"] != "localhost" {
			request, err := waitForArtifact("Collateral request", func() (attestationmaterial.Request, error) {
				return loadCollateralRequest(boot.CollateralRequestPath)
			})
			if err != nil {
				return err
			}
			client, err := attestationmaterial.NewClient(config.ATC, nil)
			if err != nil {
				return err
			}
			if err := client.UseRegistryCredential(externalConfig.GetSecret(attestationmaterial.RegistryTokenSecret)); err != nil {
				return err
			}
			cache := attestationmaterial.NewCache(request, client)
			collateralCache = cache
			if externalConfig.GetSecret(attestationmaterial.RegistryTokenSecret) != "" {
				privateMaintenance = cache
			}
		}

		serverIdentity, err := waitForArtifact("HPKE identity", func() (*identity.Identity, error) {
			return identity.FromFile(boot.HPKEKeyPath)
		})
		if err != nil {
			return err
		}

		// Build identity body for fresh attestation (binds TLS key + HPKE key to hardware)
		realCertParsed := cert.Load()
		tlsPub, ok := realCertParsed.PrivateKey.(*ecdsa.PrivateKey)
		if !ok {
			return fmt.Errorf("TLS key is not ECDSA")
		}
		hpkePQKey, hpkeKey, err := tinfoilattestation.HPKEPublicKeys(serverIdentity)
		if err != nil {
			return err
		}
		identityBody := tinfoilattestation.Identity{
			TLSKeyFP:  tlsutil.KeyFPBytes(&tlsPub.PublicKey),
			HPKEKey:   hpkeKey,
			HPKEPQKey: hpkePQKey,
		}

		identityBody.Workload, err = waitForArtifact("Attested workload keys", func() ([]envelope.CryptoMaterialItem, error) {
			return attestedkeys.ReadPublic(boot.AttestedKeysDir)
		})
		if err != nil {
			return err
		}

		expectedGPUs := config.ExpectedGPUs
		log.Printf("Expected %d GPU(s) for attestation", expectedGPUs)

		observabilityHandler := NewObservabilityServer(identityBody, expectedGPUs, serverIdentity, realCertParsed, collateralCache, config, externalConfig)
		handler.Store(http.HandlerFunc(observabilityHandler.ServeHTTP))

		log.Println("Shim observability ready")

		// Wait for all boot stages (except shim) to resolve before proxying
		// workload traffic. Well-known observability endpoints stay live while
		// containers load, restart, or fail.
		waitUntil(func() bool {
			state, err := boot.Load()
			if err != nil {
				return false
			}
			for _, s := range state.Stages {
				if s.Status == boot.StatusPending && s.Name != boot.StageShim {
					return false
				}
			}
			return true
		})

		if state, err := boot.Load(); err == nil && state.HasFailed() {
			return fmt.Errorf("boot stage failed, not enabling proxy")
		}

		// API key validator
		var validator key.Validator
		if config.ControlPlane != "" {
			controlPlaneURL, err := url.Parse(config.ControlPlane)
			if err != nil {
				return fmt.Errorf("parsing control plane URL: %w", err)
			}

			if config.Authenticated {
				onlineValidator, err := online.NewValidator(controlPlaneURL.JoinPath("api", "shim", "validate-key").String())
				if err != nil {
					return fmt.Errorf("initializing API key verifier: %w", err)
				}
				validator = newKeyValidator(config, controlPlaneURL, onlineValidator)
			} else {
				log.Println("Warning: API key verification disabled (unauthenticated endpoint)")
			}
		} else {
			log.Println("Warning: API key verification disabled (no control plane)")
		}

		var rateLimiter *RateLimiter
		if config.RateLimit > 0 {
			rateLimiter = NewRateLimiter(rate.Limit(config.RateLimit), config.RateBurst)
		}

		targets, links, err := publishedPorts(boot.RuntimeConfigPath)
		if err != nil {
			return fmt.Errorf("loading published ports: %w", err)
		}
		upstream := portalTo(links, config.UpstreamContainer, config.UpstreamPort)
		log.Printf("Shim upstream resolved: %s → %s", config.UpstreamContainer, upstream.address)

		fullHandler := NewShimServer(validator, rateLimiter, identityBody, expectedGPUs, serverIdentity, realCertParsed, collateralCache, config, externalConfig, upstream, targets)
		handler.Store(http.HandlerFunc(fullHandler.ServeHTTP))

		log.Println("Shim fully operational")
		return nil
	}()

	if err != nil {
		log.Printf("Shim upgrade failed: %v", err)
		boot.RecordStage(boot.StageShim, boot.StatusFailed, time.Since(start), err.Error())
	} else {
		if privateMaintenance != nil {
			go privateMaintenance.Maintain(ctx)
		}
		boot.RecordStage(boot.StageShim, boot.StatusOK, time.Since(start), "")
	}
	boot.Complete()
}

// newKeyValidator returns the validator of an authenticated shim. With scoped
// auth the control plane decides every credential.
func newKeyValidator(config *shimconfig.Config, controlPlaneURL *url.URL, onlineValidator key.Validator) key.Validator {
	// An accepted opaque key proceeds while the control plane is
	// asked again in the background, so steady traffic does not
	// wait on it. /metrics always waits for the answer.
	chain := key.Validator(key.NewCache(onlineValidator))
	if !config.ScopedAuth {
		// Verify OAuth JWT access tokens locally against the control
		// plane's JWKS so they need no per-request round trip; opaque
		// keys still fall through to the online validator. The JWKS
		// loads best-effort and self-heals via refresh, so a
		// control-plane blip at boot never disables local verification.
		jwksURL := controlPlaneURL.JoinPath(".well-known", "jwks.json").String()
		jwtValidator := localjwt.NewValidator(jwksURL, config.ControlPlane, localjwt.AccessTokenAudience, localjwt.RequiredScope)
		log.Println("Local JWT validation enabled (OAuth access tokens verified in-enclave)")
		chain = key.NewChain(jwtValidator, chain)
	}
	return &metricsValidator{online: onlineValidator, chain: chain}
}

// waitForArtifact polls load until it succeeds or boot fails.
func waitForArtifact[T any](name string, load func() (T, error)) (T, error) {
	for {
		state, _ := boot.Load()
		if state != nil && state.HasFailed() {
			var zero T
			return zero, fmt.Errorf("boot failed before %s was provisioned", name)
		}
		val, err := load()
		if err == nil {
			log.Printf("%s loaded", name)
			return val, nil
		}
		time.Sleep(artifactPollInterval)
	}
}

func waitUntil(cond func() bool) {
	for !cond() {
		time.Sleep(artifactPollInterval)
	}
}

func generateEphemeralCert() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, nil
}
