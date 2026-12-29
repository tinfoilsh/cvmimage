package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"

	"tinfoil/internal/attestation"
	"tinfoil/internal/attestationmaterial"
	"tinfoil/internal/boot"
	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/retry"
)

const (
	keyserverFetchTimeout     = 60 * time.Second
	maxKeyserverChallengeBody = 1024
	maxKeyserverResponseBody  = 8 << 20

	bootFetchRetryInitial     = time.Second
	bootFetchRetryMax         = 30 * time.Second
	collateralFetchDeadline   = 3 * time.Minute
	keyserverRequestDeadline  = 2 * time.Minute
	maxAssemblyFailedAttempts = 3
)

var (
	// Spaces the few retries of an assembly failure so they can outlast a
	// short upstream outage.
	assemblyFailedRetryDelay = 15 * time.Second
	collateralRetry          = retry.Policy{
		Name:            "Attestation collateral fetch",
		InitialInterval: bootFetchRetryInitial,
		MaxInterval:     bootFetchRetryMax,
		Deadline:        collateralFetchDeadline,
	}
	keyserverRetry = retry.Policy{
		Name:            "Keyserver secret request",
		InitialInterval: bootFetchRetryInitial,
		MaxInterval:     bootFetchRetryMax,
		Deadline:        keyserverRequestDeadline,
	}
)

type keyserverChallengeResponse struct {
	Nonce string `json:"nonce"`
}

type keyserverFetchRequest struct {
	Repo       string          `json:"repo"`
	SecretRefs []string        `json:"secret_refs"`
	Nonce      string          `json:"nonce"`
	Document   json.RawMessage `json:"document"`
}

// fetchKeyserverSecrets asks the keyserver for the named declared secrets.
// The keyserver authenticates a fresh v3 document and binds it to the mTLS
// certificate before releasing any value.
func fetchKeyserverSecrets(
	ctx context.Context,
	config *Config,
	ext *shimconfig.ExternalConfig,
	nodeID *NodeIdentity,
	collateralRequest attestationmaterial.Request,
	names []string,
) (map[string]string, error) {
	if ext == nil || ext.Metadata.Repo == "" {
		return nil, fmt.Errorf("keyserver secret fetch requires repository metadata")
	}
	if nodeID == nil {
		return nil, fmt.Errorf("keyserver secret fetch requires boot identity")
	}
	if _, err := keyserverBaseURL(config.KeyserverURL); err != nil {
		return nil, err
	}

	cert, err := tls.LoadX509KeyPair(boot.TLSCertPath, boot.TLSKeyPath)
	if err != nil {
		return nil, fmt.Errorf("loading enclave TLS certificate: %w", err)
	}

	// Fetch collateral before obtaining the short-lived challenge nonce. The
	// final document carries this untrusted transport for offline verification.
	collateral, err := prefetchKeyserverCollateral(ctx, config, collateralRequest, ext.GetSecret(attestationmaterial.RegistryTokenSecret))
	if err != nil {
		return nil, err
	}

	client := keyserverClient(cert)
	identityBody := nodeID.attestationBody()
	// Each attempt takes a fresh challenge because a nonce admits one fetch.
	secrets, err := retry.Do(ctx, keyserverRetry, func(ctx context.Context) (map[string]string, error) {
		nonce, err := keyserverChallenge(ctx, client, config.KeyserverURL)
		if err != nil {
			return nil, fmt.Errorf("requesting keyserver challenge: %w", err)
		}
		var nonce32 [envelope.NonceSize]byte
		copy(nonce32[:], nonce)
		deviceEvidence, err := attestation.CollectDeviceEvidence(nonce32, config.GPUs)
		if err != nil {
			return nil, fmt.Errorf("collecting keyserver device evidence: %w", err)
		}

		document, err := attestation.BuildAttestation(
			identityBody.CryptoMaterial(),
			nonce,
			deviceEvidence,
			collateral,
		)
		if err != nil {
			return nil, fmt.Errorf("building keyserver attestation: %w", err)
		}
		return keyserverFetch(ctx, client, config.KeyserverURL, keyserverFetchRequest{
			Repo:       ext.Metadata.Repo,
			SecretRefs: names,
			Nonce:      hex.EncodeToString(nonce),
			Document:   document,
		})
	})
	if err != nil {
		return nil, err
	}
	log.Printf("Keyserver released %d secret(s) for %s", len(secrets), ext.Metadata.Repo)
	return secrets, nil
}

func prefetchKeyserverCollateral(
	ctx context.Context,
	config *Config,
	request attestationmaterial.Request,
	registryToken string,
) (wire.Response, error) {
	if request.Validate() != nil {
		return wire.Response{}, fmt.Errorf("keyserver secret fetch requires an attestation document")
	}
	client, err := attestationmaterial.NewClient(config.ShimCfg.ATC, nil)
	if err != nil {
		return wire.Response{}, fmt.Errorf("creating ATC client: %w", err)
	}
	if err := client.UseRegistryCredential(registryToken); err != nil {
		return wire.Response{}, err
	}
	assemblyFailures := 0
	response, err := retry.Do(ctx, collateralRetry, func(ctx context.Context) (wire.Response, error) {
		response, err := client.Fetch(ctx, request)
		// A 400 assembly failure may be an upstream outage, so a few attempts
		// are allowed before it is treated as a bad request.
		if errors.Is(err, attestationmaterial.ErrAssemblyFailed) {
			assemblyFailures++
			if assemblyFailures < maxAssemblyFailedAttempts {
				return response, retry.Transient(err, assemblyFailedRetryDelay)
			}
		}
		return response, err
	})
	if err != nil {
		return wire.Response{}, fmt.Errorf("prefetching keyserver collateral: %w", err)
	}
	return response, nil
}

func mergeKeyserverSecrets(names []string, secrets map[string]string, ext *shimconfig.ExternalConfig) error {
	if len(secrets) != len(names) {
		return fmt.Errorf("keyserver returned %d secret(s), expected %d", len(secrets), len(names))
	}
	for _, name := range names {
		value, ok := secrets[name]
		if !ok || value == "" || value == "null" {
			return fmt.Errorf("keyserver did not return declared secret %q", name)
		}
	}

	if ext.Secrets == nil {
		ext.Secrets = make(map[string]string, len(secrets))
	}
	for name, value := range secrets {
		ext.Secrets[name] = value
	}
	return nil
}

// keyserverClient presents the enclave certificate and refuses redirects so
// the measured keyserver origin is the only peer that can request that
// credential.
func keyserverClient(cert tls.Certificate) *http.Client {
	return &http.Client{
		Timeout: keyserverFetchTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: http.DefaultTransport.(*http.Transport).DialContext,
			TLSClientConfig: &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
}

func keyserverChallenge(ctx context.Context, client *http.Client, base string) ([]byte, error) {
	endpoint, err := keyserverEndpoint(base, "challenge")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, retry.Transport(err)
	}
	defer resp.Body.Close()
	var challenge keyserverChallengeResponse
	if err := decodeKeyserverResponse(resp, maxKeyserverChallengeBody, &challenge); err != nil {
		return nil, err
	}
	if challenge.Nonce != strings.ToLower(challenge.Nonce) {
		return nil, fmt.Errorf("keyserver returned a non-canonical nonce")
	}
	nonce, err := hex.DecodeString(challenge.Nonce)
	if err != nil || len(nonce) != envelope.NonceSize {
		return nil, fmt.Errorf("keyserver returned an invalid nonce")
	}
	return nonce, nil
}

func keyserverFetch(ctx context.Context, client *http.Client, base string, request keyserverFetchRequest) (map[string]string, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	endpoint, err := keyserverEndpoint(base, "fetch")
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, retry.Transport(err)
	}
	defer resp.Body.Close()
	var secrets map[string]string
	if err := decodeKeyserverResponse(resp, maxKeyserverResponseBody, &secrets); err != nil {
		return nil, err
	}
	return secrets, nil
}

func keyserverEndpoint(base, path string) (string, error) {
	parsed, err := keyserverBaseURL(base)
	if err != nil {
		return "", err
	}
	return parsed.JoinPath(path).String(), nil
}

func keyserverBaseURL(base string) (*url.URL, error) {
	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		return nil, fmt.Errorf("keyserver-url must be an https URL without userinfo, got %q", base)
	}
	return parsed, nil
}

func decodeKeyserverResponse(response *http.Response, limit int64, target any) error {
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return retry.Transient(fmt.Errorf("reading keyserver response: %w", err), 0)
	}
	if response.StatusCode != http.StatusOK {
		body = body[:min(int64(len(body)), limit)]
		return retry.Status(response.StatusCode, response.Header, fmt.Errorf("%s: %s", response.Status, strings.TrimSpace(string(body))))
	}
	if int64(len(body)) > limit {
		return fmt.Errorf("keyserver response exceeds %d bytes", limit)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decoding keyserver response: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return fmt.Errorf("decoding keyserver response: trailing JSON data")
	}
	return nil
}
