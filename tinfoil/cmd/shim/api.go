package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	tinfoilattestation "tinfoil/internal/attestation"
	"tinfoil/internal/boot"
	"tinfoil/internal/config"
	"tinfoil/internal/key"
	"tinfoil/internal/metrics"

	"github.com/tinfoilsh/encrypted-http-body-protocol/identity"
	ehbpProtocol "github.com/tinfoilsh/encrypted-http-body-protocol/protocol"
	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"
)

const (
	attestationFormatHeader = "Tinfoil-Pt"
	attestationPath         = "/.well-known/tinfoil-attestation"
	attestationV3Path       = attestationPath + "/v3"
	// attestationTimestampedPath serves a v3 document that binds the
	// enclave's time in place of a verifier's nonce.
	attestationTimestampedPath = attestationV3Path + "/timestamped"
	// attestationInternalPath serves, only over the local attestation socket, a v3
	// document that binds both a workload's nonce and the enclave's time.
	attestationInternalPath = attestationV3Path + "/internal"
)

// corsPreflightMaxAgeSeconds is how long a browser may reuse a preflight's
// answer. Without it a browser asks again after five seconds, so nearly every
// cross-origin request costs a second round trip. Chromium honors at most two
// hours. The origin is still checked on every request itself.
const corsPreflightMaxAgeSeconds = 2 * 60 * 60

type collateralSource interface {
	Current(context.Context) (wire.Response, error)
}

// pathMatchesPattern checks if a request path matches a pattern.
// Patterns can be exact matches or use a trailing * for segment-boundary prefix matching.
// Examples:
//   - "/v1/models" matches only "/v1/models"
//   - "/v1/user/*" matches "/v1/user/123", "/v1/user/abc/settings", etc.
func pathMatchesPattern(pattern, path string) bool {
	prefix, wildcard := strings.CutSuffix(pattern, "*")
	if !wildcard {
		return pattern == path
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix)
	}
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// pathAllowed checks if the request path matches any of the allowed patterns.
func pathAllowed(allowedPaths []string, path string) bool {
	for _, pattern := range allowedPaths {
		if pathMatchesPattern(pattern, path) {
			return true
		}
	}
	return false
}

func requestedHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	return strings.ToLower(host)
}

// requiresAuth reports whether path requires API key authentication.
// If authenticatedEndpoints is nil (not configured), it defaults to only
// requiring auth for /v1/chat/completions for backwards compatibility.
// If authenticatedEndpoints is an empty slice, no paths require auth.
func requiresAuth(authenticatedEndpoints *[]string, path string) bool {
	if authenticatedEndpoints == nil {
		return path == "/v1/chat/completions"
	}
	return pathAllowed(*authenticatedEndpoints, path)
}

// metricsValidator validates /metrics online-only: the local JWT leg accepts
// any inference-scoped token without consulting the control plane, which would
// bypass its admin-key requirement for /metrics. All other paths use the full
// chain.
type metricsValidator struct {
	online key.Validator
	chain  key.Validator
}

func (v *metricsValidator) Validate(req key.Request) error {
	if req.Path == "/metrics" {
		return v.online.Validate(req)
	}
	return v.chain.Validate(req)
}

// extractBearerToken returns the token portion of an Authorization header,
// accepting any capitalization of the "Bearer" scheme.
func extractBearerToken(header string) string {
	const scheme = "bearer "
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return ""
	}
	return strings.TrimSpace(header[len(scheme):])
}

// writeValidationFailure returns the refusal the validator wrote. Its status
// passes through unchanged so relays that cannot decrypt an EHBP error body
// can still tell exhausted credit (402) from rate limiting (429).
func writeValidationFailure(w http.ResponseWriter, err error) {
	var refusal *key.ValidationError
	if !errors.As(err, &refusal) || refusal.StatusCode < http.StatusBadRequest || refusal.StatusCode > maxHTTPErrorStatus {
		writeAPIError(w, errServer)
		return
	}
	if refusal.RetryAfter != "" {
		w.Header().Set("Retry-After", refusal.RetryAfter)
	}
	writeAPIError(w, apiError{
		status:  refusal.StatusCode,
		errType: refusal.Type,
		code:    refusal.Code,
		message: refusal.Message,
	})
}

func corsMiddleware(config *config.Config, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			// Allow only configured origins
			if len(config.OriginDomains) > 0 && !slices.Contains(config.OriginDomains, origin) {
				// CORS origin not allowed
				writeAPIError(w, errOriginNotAllowed)
				return
			}

			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin") // cache
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, PUT, POST, HEAD, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Expose-Headers", "Ehbp-Encapsulated-Key, Ehbp-Response-Nonce, Content-Type, Tinfoil-Pt, Retry-After")

			// Echo requested headers or use a safe default
			reqHdr := r.Header.Get("Access-Control-Request-Headers")
			if reqHdr == "" {
				reqHdr = "Authorization, Content-Type, Ehbp-Encapsulated-Key"
			}
			w.Header().Set("Access-Control-Allow-Headers", reqHdr)

			if r.Method == http.MethodOptions {
				// CORS preflight
				w.Header().Set("Access-Control-Max-Age", strconv.Itoa(corsPreflightMaxAgeSeconds))
				w.WriteHeader(http.StatusNoContent)
				return
			}

			// CORS allowed
		}

		next.ServeHTTP(w, r)
	})
}

func NewShimServer(
	validator key.Validator,
	rateLimiter *RateLimiter,
	identityBody tinfoilattestation.Identity,
	expectedGPUs int,
	ehbpIdentity *identity.Identity,
	tlsCert *tls.Certificate,
	collateralSource collateralSource,
	config *config.Config,
	externalConfig *config.ExternalConfig,
	upstreamAddr string,
	tunnelTargets map[string]bool,
) http.Handler {
	ehbpMiddleware := ehbpIdentity.Middleware()
	mux := http.NewServeMux()

	proxy := httputil.ReverseProxy{
		Director: func(req *http.Request) {
			originalHost := req.Host

			req.URL.Scheme = "http"
			req.URL.Host = upstreamAddr
			req.Header.Set("Host", "localhost")
			req.Host = "localhost"
			req.Header.Del(ehbpProtocol.EncapsulatedKeyHeader)

			// Forward original host and protocol to the upstream
			req.Header.Del("Forwarded")
			req.Header.Del("X-Forwarded-Host")
			req.Header.Set("Forwarded", fmt.Sprintf("host=\"%s\"", originalHost))
			req.Header.Set("X-Forwarded-Host", originalHost)

			// proxied
		},
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Access-Control-Allow-Origin")
			res.Header.Del("Access-Control-Allow-Credentials")
			res.Header.Del(ehbpProtocol.ResponseNonceHeader)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("proxy error: %v", err)
			writeAPIError(w, errUpstreamUnreachable)
		},
	}

	// A CONNECT carries no path for requiresAuth to match, so it always needs a key.
	authorize := func(w http.ResponseWriter, r *http.Request) bool {
		apiKey := extractBearerToken(r.Header.Get("Authorization"))
		if validator != nil && (r.Method == http.MethodConnect || requiresAuth(config.AuthenticatedEndpoints, r.URL.Path)) {
			if len(apiKey) == 0 {
				writeAPIError(w, errAPIKeyRequired)
				return false
			}

			validationReq := key.Request{
				APIKey:        apiKey,
				Domain:        strings.ToLower(externalConfig.Env["DOMAIN"]),
				RequestedHost: requestedHost(r),
				Path:          r.URL.Path,
				ScopeRequired: config.ScopedAuth,
			}

			if err := validator.Validate(validationReq); err != nil {
				log.Printf("Warning: failed to validate API key: %v", err)
				writeValidationFailure(w, err)
				return false
			}
		}

		if rateLimiter != nil {
			if apiKey == "" {
				writeAPIError(w, errAPIKeyRequired)
				return false
			}
			limiter := rateLimiter.Limit(apiKey)
			if reservation := limiter.Reserve(); !reservation.OK() || reservation.Delay() > 0 {
				// Reserve reports how long until a token frees up; cancel so
				// the rejected request does not consume it.
				delay := reservation.Delay()
				reservation.Cancel()
				w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(delay)))
				writeAPIError(w, errRateLimited)
				return false
			}
		}
		return true
	}

	proxyHandler := ehbpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !authorize(w, r) {
			return
		}
		proxy.ServeHTTP(w, r)
	}))

	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(config.Paths) > 0 && !pathAllowed(config.Paths, r.URL.Path) {
			writeAPIError(w, errNotFound)
			return
		}
		proxyHandler.ServeHTTP(w, r)
	}))

	registerObservabilityHandlers(mux, ehbpMiddleware, identityBody, expectedGPUs, ehbpIdentity, tlsCert, collateralSource, externalConfig)

	// Fail closed: an authenticated deployment with no validator must not tunnel.
	if config.Authenticated && validator == nil {
		tunnelTargets = nil
	}
	return wrapShimMux(config, tunnels(tunnelTargets, authorize, mux))
}

func NewObservabilityServer(
	identityBody tinfoilattestation.Identity,
	expectedGPUs int,
	ehbpIdentity *identity.Identity,
	tlsCert *tls.Certificate,
	collateralSource collateralSource,
	config *config.Config,
	externalConfig *config.ExternalConfig,
) http.Handler {
	ehbpMiddleware := ehbpIdentity.Middleware()
	mux := http.NewServeMux()
	registerObservabilityHandlers(mux, ehbpMiddleware, identityBody, expectedGPUs, ehbpIdentity, tlsCert, collateralSource, externalConfig)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeWorkloadUnavailable(w)
	})
	return wrapShimMux(config, mux)
}

func wrapShimMux(config *config.Config, mux http.Handler) http.Handler {
	globalMiddleware := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(attestationFormatHeader, envelope.AttestationV3Format)
			next.ServeHTTP(w, r)
		})
	}
	return corsMiddleware(config, globalMiddleware(mux))
}

// assembleDocument makes the final document from device evidence and collateral.
type assembleDocument func(deviceEvidence []envelope.DeviceEvidenceItem, collateral wire.Response) (json.RawMessage, error)

// documentBuilder fetches the current collateral, collects device evidence
// under evidenceNonce, and passes both to assemble to make the document.
type documentBuilder func(ctx context.Context, evidenceNonce [envelope.NonceSize]byte, assemble assembleDocument) (json.RawMessage, *apiError)

func newDocumentBuilder(
	expectedGPUs int,
	collateralSource collateralSource,
) documentBuilder {
	return func(ctx context.Context, evidenceNonce [envelope.NonceSize]byte, assemble assembleDocument) (json.RawMessage, *apiError) {
		var collateral wire.Response
		if collateralSource != nil {
			var err error
			collateral, err = collateralSource.Current(ctx)
			if err != nil {
				log.Printf("Attestation collateral unavailable: %v", err)
				return nil, &errCollateralUnavailable
			}
		}
		deviceEvidence, err := tinfoilattestation.CollectDeviceEvidence(evidenceNonce, expectedGPUs)
		if err != nil {
			log.Printf("Device evidence collection failed for %d expected GPU(s): %v", expectedGPUs, err)
			return nil, &errGPUEvidenceUnavailable
		}
		fresh, err := assemble(deviceEvidence, collateral)
		if err != nil {
			log.Printf("Fresh attestation failed: %v", err)
			return nil, &errAttestationBuildFailed
		}
		return fresh, nil
	}
}

// newInternalDocumentHandler returns a document that binds the nonce a workload
// sends and the current time. Only the attestation socket uses it.
func newInternalDocumentHandler(
	identityBody tinfoilattestation.Identity,
	expectedGPUs int,
	ehbpIdentity *identity.Identity,
	collateralSource collateralSource,
) http.Handler {
	build := newDocumentBuilder(expectedGPUs, collateralSource)
	return metrics.ObserveAttestation(metrics.AttestationEndpointInternal, ehbpIdentity.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(attestationFormatHeader, envelope.AttestationV3Format)
		now := time.Now()
		if !clockConfirmed(boot.ClockConfirmedAt, now) {
			writeAPIError(w, errClockUnconfirmed)
			return
		}
		nonce, err := hex.DecodeString(r.URL.Query().Get("nonce"))
		if err != nil || len(nonce) != envelope.NonceSize {
			writeAPIError(w, errInvalidNonce)
			return
		}
		issuedAt := now.Truncate(time.Second)
		fresh, failure := build(r.Context(), [envelope.NonceSize]byte(envelope.InternalNonce(issuedAt, nonce)), func(deviceEvidence []envelope.DeviceEvidenceItem, collateral wire.Response) (json.RawMessage, error) {
			return tinfoilattestation.BuildInternalAttestation(identityBody.CryptoMaterial(), nonce, issuedAt, deviceEvidence, collateral)
		})
		if failure != nil {
			writeAPIError(w, *failure)
			return
		}
		json.NewEncoder(w).Encode(fresh)
	})))
}

func registerObservabilityHandlers(
	mux *http.ServeMux,
	ehbpMiddleware func(http.Handler) http.Handler,
	identityBody tinfoilattestation.Identity,
	expectedGPUs int,
	ehbpIdentity *identity.Identity,
	tlsCert *tls.Certificate,
	collateralSource collateralSource,
	externalConfig *config.ExternalConfig,
) {
	build := newDocumentBuilder(expectedGPUs, collateralSource)
	attestationHandler := ehbpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		query, err := url.ParseQuery(r.URL.RawQuery)
		nonces := query["nonce"]
		if err != nil || len(query) != 1 || len(nonces) != 1 || nonces[0] == "" {
			writeAPIError(w, errInvalidNonce)
			return
		}

		// Fresh v3 attestation with nonce: ?nonce=<64 hex chars>
		nonce, err := hex.DecodeString(nonces[0])
		if err != nil || len(nonce) != envelope.NonceSize {
			writeAPIError(w, errInvalidNonce)
			return
		}
		var nonce32 [envelope.NonceSize]byte
		copy(nonce32[:], nonce)
		fresh, failure := build(r.Context(), nonce32, func(deviceEvidence []envelope.DeviceEvidenceItem, collateral wire.Response) (json.RawMessage, error) {
			return tinfoilattestation.BuildAttestation(identityBody.CryptoMaterial(), nonce, deviceEvidence, collateral)
		})
		if failure != nil {
			writeAPIError(w, *failure)
			return
		}

		w.Header().Set(attestationFormatHeader, envelope.AttestationV3Format)
		json.NewEncoder(w).Encode(fresh)
	}))
	timestamped := &timestampedAttestation{now: time.Now, build: func(ctx context.Context, issuedAt time.Time) (json.RawMessage, *apiError) {
		return build(ctx, [envelope.NonceSize]byte(envelope.TimestampNonce(issuedAt)), func(deviceEvidence []envelope.DeviceEvidenceItem, collateral wire.Response) (json.RawMessage, error) {
			return tinfoilattestation.BuildTimestampedAttestation(identityBody.CryptoMaterial(), issuedAt, deviceEvidence, collateral)
		})
	}}
	timestampedHandler := ehbpMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(attestationFormatHeader, envelope.AttestationV3Format)
		if !clockConfirmed(boot.ClockConfirmedAt, time.Now()) {
			writeAPIError(w, errClockUnconfirmed)
			return
		}
		document, failure := timestamped.current(r.Context())
		if failure != nil {
			writeAPIError(w, *failure)
			return
		}
		json.NewEncoder(w).Encode(document)
	}))
	mux.Handle("GET "+attestationTimestampedPath, metrics.ObserveAttestation(metrics.AttestationEndpointTimestamped, timestampedHandler))
	mux.Handle(attestationPath, metrics.ObserveAttestation(metrics.AttestationEndpointUnversioned, attestationHandler))
	versionedAttestationHandler := metrics.ObserveAttestation(metrics.AttestationEndpointV3, attestationHandler)
	mux.Handle("GET "+attestationV3Path, versionedAttestationHandler)
	mux.Handle("GET "+attestationV3Path+"/{$}", versionedAttestationHandler)
	mux.HandleFunc(attestationPath+"/", func(w http.ResponseWriter, r *http.Request) {
		writeAPIError(w, errNotFound)
	})

	mux.HandleFunc("/.well-known/tinfoil-certificate", func(w http.ResponseWriter, r *http.Request) {
		if tlsCert == nil || len(tlsCert.Certificate) == 0 {
			http.Error(w, "Certificate not available", http.StatusServiceUnavailable)
			return
		}

		// Encode the leaf certificate as PEM
		certPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: tlsCert.Certificate[0],
		})

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{
			"certificate": string(certPEM),
		})
	})

	mux.HandleFunc("/.well-known/tinfoil-boot-stages", func(w http.ResponseWriter, r *http.Request) {
		state, err := boot.Load()
		if err != nil {
			http.Error(w, "boot state not available", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(state)
	})

	mux.HandleFunc("/.well-known/tinfoil-metrics", metrics.HandleMetrics(externalConfig))
	mux.HandleFunc("/.well-known/metrics", metrics.HandlePrometheusMetrics(&externalConfig.Metadata, externalConfig.MetricsAPIKey))
	mux.HandleFunc("/.well-known/tinfoil-containers", containersHandler())
	mux.HandleFunc(shutdownPath, shutdownHandler(externalConfig.ShutdownToken, signalInit))
	mux.HandleFunc(ehbpProtocol.KeysPath, ehbpIdentity.ConfigHandler)
}

// writeWorkloadUnavailable answers requests that arrive before the workload
// proxy is serving. A failed boot is permanent for this VM and must not read
// as a transient; a pending boot invites a retry. The boot state is attached
// so operators can see which stage is at fault.
func writeWorkloadUnavailable(w http.ResponseWriter) {
	apiErr := errServiceStarting
	var state any
	if s, err := boot.Load(); err == nil {
		state = s
		if s.HasFailed() {
			apiErr = errServiceFailed
		}
	}
	body := map[string]any{"error": apiErr.envelope().Error}
	if state != nil {
		body["boot"] = state
	}

	w.Header().Set("Content-Type", "application/json")
	if apiErr.code == errCodeServiceStarting {
		w.Header().Set("Retry-After", strconv.Itoa(serviceStartingRetryAfterSeconds))
	}
	w.WriteHeader(apiErr.status)
	json.NewEncoder(w).Encode(body)
}
