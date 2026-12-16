package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wire "github.com/tinfoilsh/tinfoil-go/collaterals"
	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"

	"tinfoil/internal/attestationmaterial"
	shimconfig "tinfoil/internal/config"
	"tinfoil/internal/retry"
)

func TestMergeKeyserverSecretsRequiresExactResponse(t *testing.T) {
	for _, test := range []struct {
		name    string
		secrets map[string]string
	}{
		{name: "missing", secrets: map[string]string{}},
		{name: "empty", secrets: map[string]string{"API_KEY": ""}},
		{name: "null", secrets: map[string]string{"API_KEY": "null"}},
		{name: "wrong name", secrets: map[string]string{"OTHER": "value"}},
		{name: "extra", secrets: map[string]string{"API_KEY": "value", "OTHER": "value"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := mergeKeyserverSecrets([]string{"API_KEY"}, test.secrets, &shimconfig.ExternalConfig{}); err == nil {
				t.Fatal("invalid keyserver response accepted")
			}
		})
	}
}

func TestMergeKeyserverSecrets(t *testing.T) {
	external := &shimconfig.ExternalConfig{Secrets: map[string]string{"EXISTING": "value"}}
	if err := mergeKeyserverSecrets([]string{"API_KEY"}, map[string]string{"API_KEY": "secret"}, external); err != nil {
		t.Fatal(err)
	}
	if external.Secrets["API_KEY"] != "secret" || external.Secrets["EXISTING"] != "value" {
		t.Fatalf("external secrets = %#v", external.Secrets)
	}
}

func TestKeyserverChallengeAndFetchProtocol(t *testing.T) {
	nonce := strings.Repeat("01", 32)
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		switch request.URL.Path {
		case "/challenge":
			if request.Method != http.MethodPost {
				t.Fatalf("challenge method = %s", request.Method)
			}
			return jsonResponse(http.StatusOK, `{"nonce":"`+nonce+`"}`), nil
		case "/fetch":
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Fatal(err)
			}
			var decoded map[string]json.RawMessage
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatal(err)
			}
			if _, found := decoded["token"]; found {
				t.Fatal("keyserver request carried a token")
			}
			if string(decoded["nonce"]) != `"`+nonce+`"` ||
				string(decoded["repo"]) != `"tinfoilsh/workload"` ||
				string(decoded["secret_refs"]) != `["API_KEY"]` ||
				string(decoded["document"]) != `{"format":"test"}` {
				t.Fatalf("fetch request = %s", body)
			}
			return jsonResponse(http.StatusOK, `{"API_KEY":"secret"}`), nil
		default:
			t.Fatalf("unexpected path %s", request.URL.Path)
			return nil, nil
		}
	})}

	challenge, err := keyserverChallenge(context.Background(), client, "https://keyserver.example")
	if err != nil {
		t.Fatal(err)
	}
	secrets, err := keyserverFetch(context.Background(), client, "https://keyserver.example", keyserverFetchRequest{
		Repo:       "tinfoilsh/workload",
		SecretRefs: []string{"API_KEY"},
		Nonce:      nonce,
		Document:   json.RawMessage(`{"format":"test"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(challenge) != 32 || secrets["API_KEY"] != "secret" || requests != 2 {
		t.Fatalf("challenge/secrets/requests = %d/%v/%d", len(challenge), secrets, requests)
	}
}

func TestKeyserverChallengeRejectsMalformedResponse(t *testing.T) {
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusOK, `{"nonce":"00","extra":true}`), nil
	})}
	if _, err := keyserverChallenge(context.Background(), client, "https://keyserver.example"); err == nil {
		t.Fatal("malformed challenge accepted")
	}
}

func TestKeyserverClientRejectsRedirects(t *testing.T) {
	client := keyserverClient(tls.Certificate{})
	if err := client.CheckRedirect(&http.Request{}, nil); err != http.ErrUseLastResponse {
		t.Fatalf("redirect error = %v", err)
	}
}

func TestPrefetchKeyserverCollateral(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/attestation-collaterals" {
			t.Fatalf("path = %s", request.URL.Path)
		}
		var collateralRequest attestationmaterial.Request
		if err := json.NewDecoder(request.Body).Decode(&collateralRequest); err != nil {
			t.Fatal(err)
		}
		if collateralRequest.Repo != "tinfoilsh/workload" || collateralRequest.Tag != "v1.2.3" || collateralRequest.Version != attestationmaterial.RequestVersionDocument || collateralRequest.Profile != wire.FormatV3 {
			t.Fatalf("request = %#v", collateralRequest)
		}
		parsed, err := envelope.Parse(collateralRequest.Document, make([]byte, envelope.NonceSize))
		if err != nil {
			t.Fatal(err)
		}
		if string(parsed.CPUEvidence().Report) != "raw quote" || len(parsed.CryptoMaterialItems()) != 0 || len(parsed.DeviceEvidenceItems()) != 0 {
			t.Fatal("incorrect preflight evidence")
		}
		var draft struct {
			Collateral []json.RawMessage `json:"collateral"`
		}
		if err := json.Unmarshal(collateralRequest.Document, &draft); err != nil || draft.Collateral == nil || len(draft.Collateral) != 0 {
			t.Fatalf("preflight collateral must be an empty array: %v", err)
		}
		_ = json.NewEncoder(w).Encode(wire.Response{
			Format:    wire.FormatV3,
			ExpiresAt: time.Now().Add(time.Hour),
		})
	}))
	defer server.Close()

	config := &Config{ShimCfg: &shimconfig.Config{ATC: server.URL}}
	external := &shimconfig.ExternalConfig{Metadata: shimconfig.Metadata{Repo: "tinfoilsh/workload", Tag: "v1.2.3", Digest: strings.Repeat("a", 64)}}
	empty, err := envelope.Build(envelope.BuildInput{Nonce: make([]byte, envelope.NonceSize), CollateralFormat: wire.FormatV3}, func([64]byte) (string, []byte, error) {
		return envelope.SEVSNPReportV1Format, []byte("raw quote"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/collateral-request.json"
	collateralRequest, err := writeCollateralRequest(path, empty, external.Metadata, "", "", false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted attestationmaterial.Request
	if err := json.Unmarshal(data, &persisted); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(persisted, collateralRequest) {
		t.Fatalf("persisted request = %#v, want %#v", persisted, collateralRequest)
	}
	collateral, err := prefetchKeyserverCollateral(context.Background(), config, collateralRequest, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(collateral.Collateral) != 0 || collateral.Format != wire.FormatV3 {
		t.Fatalf("collateral = %#v", collateral)
	}
}

func TestKeyserverResponsesClassifyTransientFailures(t *testing.T) {
	for status, transient := range map[int]bool{
		http.StatusServiceUnavailable: true,
		http.StatusTooManyRequests:    true,
		http.StatusForbidden:          false,
		http.StatusBadRequest:         false,
	} {
		client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return jsonResponse(status, `denied`), nil
		})}
		_, err := keyserverChallenge(context.Background(), client, "https://keyserver.example")
		if err == nil || retry.IsTransient(err) != transient {
			t.Errorf("status %d: transient=%t err=%v", status, retry.IsTransient(err), err)
		}
	}
	oversized := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusBadGateway, strings.Repeat("<html>", maxKeyserverChallengeBody)), nil
	})}
	if _, err := keyserverChallenge(context.Background(), oversized, "https://keyserver.example"); !retry.IsTransient(err) {
		t.Errorf("oversized proxy error page is not transient: %.100v", err)
	}
	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("connection reset by peer")
	})}
	if _, err := keyserverFetch(context.Background(), client, "https://keyserver.example", keyserverFetchRequest{}); !retry.IsTransient(err) {
		t.Errorf("network failure is not transient: %v", err)
	}
}

func TestPrefetchKeyserverCollateralRetries(t *testing.T) {
	saved, savedDelay := collateralRetry, assemblyFailedRetryDelay
	collateralRetry.InitialInterval = time.Millisecond
	collateralRetry.MaxInterval = time.Millisecond
	assemblyFailedRetryDelay = time.Millisecond
	t.Cleanup(func() { collateralRetry, assemblyFailedRetryDelay = saved, savedDelay })

	for _, test := range []struct {
		name     string
		failures []func(http.ResponseWriter)
		attempts int32
		ok       bool
	}{
		{
			name: "outage then success",
			failures: []func(http.ResponseWriter){
				func(w http.ResponseWriter) {
					w.Header().Set("Retry-After", "0")
					http.Error(w, "upstream rate limited", http.StatusServiceUnavailable)
				},
				func(w http.ResponseWriter) { http.Error(w, "bad gateway", http.StatusBadGateway) },
			},
			attempts: 3,
			ok:       true,
		},
		{
			name: "assembly failure then success",
			failures: []func(http.ResponseWriter){
				func(w http.ResponseWriter) {
					http.Error(w, "Failed to assemble attestation collaterals", http.StatusBadRequest)
				},
			},
			attempts: 2,
			ok:       true,
		},
		{
			name: "repeated assembly failure",
			failures: repeat(maxAssemblyFailedAttempts+2, func(w http.ResponseWriter) {
				http.Error(w, "Failed to assemble attestation collaterals", http.StatusBadRequest)
			}),
			attempts: maxAssemblyFailedAttempts,
		},
		{
			name:     "bad request",
			failures: repeat(2, func(w http.ResponseWriter) { http.Error(w, "Invalid repo format", http.StatusBadRequest) }),
			attempts: 1,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempt := int(attempts.Add(1))
				if attempt <= len(test.failures) {
					test.failures[attempt-1](w)
					return
				}
				_ = json.NewEncoder(w).Encode(wire.Response{Format: wire.FormatV3, ExpiresAt: time.Now().Add(time.Hour)})
			}))
			defer server.Close()

			config := &Config{ShimCfg: &shimconfig.Config{ATC: server.URL}}
			request := attestationmaterial.Request{
				Version:  attestationmaterial.RequestVersionDocument,
				Profile:  wire.FormatV3,
				Document: json.RawMessage(`{}`),
				Repo:     "tinfoilsh/workload",
				Tag:      "v1.2.3",
				Digest:   strings.Repeat("a", 64),
			}
			_, err := prefetchKeyserverCollateral(context.Background(), config, request, "")
			if (err == nil) != test.ok || attempts.Load() != test.attempts {
				t.Fatalf("attempts=%d err=%v", attempts.Load(), err)
			}
		})
	}
}

func repeat(count int, respond func(http.ResponseWriter)) []func(http.ResponseWriter) {
	responses := make([]func(http.ResponseWriter), count)
	for index := range responses {
		responses[index] = respond
	}
	return responses
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func jsonResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}
}
