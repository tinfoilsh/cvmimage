package attestationmaterial

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	wire "github.com/tinfoilsh/tinfoil-go/collaterals"

	"tinfoil/internal/retry"
)

const (
	maxResponseSize       = 20 << 20
	RegistryTokenSecret   = "CONFIG_REGISTRY_TOKEN"
	maxRegistryTokenBytes = 8 << 10
	assemblyFailureBody   = "Failed to assemble attestation collaterals"
)

// ErrAssemblyFailed matches the service's 400 answer when it could not
// assemble collateral. Service versions that lack distinct statuses for
// upstream outages give that answer for outages and bad requests alike.
var ErrAssemblyFailed = errors.New("attestation service could not assemble collateral")

type assemblyFailure struct{ err error }

func (e assemblyFailure) Error() string      { return e.err.Error() }
func (e assemblyFailure) Unwrap() error      { return e.err }
func (assemblyFailure) Is(target error) bool { return target == ErrAssemblyFailed }

type Client struct {
	endpoint      string
	http          *http.Client
	registryToken string
}

func (c *Client) UseRegistryCredential(token string) error {
	if token == "" {
		return nil
	}
	endpoint, err := url.Parse(c.endpoint)
	if err != nil {
		return err
	}
	if endpoint.User != nil || endpoint.ForceQuery || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Scheme != "https" {
		return fmt.Errorf("registry credentials require HTTPS without userinfo, query, or fragment")
	}
	if token == "" || len(token) > maxRegistryTokenBytes {
		return fmt.Errorf("invalid registry credential size")
	}
	c.registryToken = token
	return nil
}

func NewClient(baseURL string, httpClient *http.Client) (*Client, error) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("parsing ATC URL: %w", err)
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("ATC URL must use http or https")
	}
	if base.Hostname() == "" {
		return nil, fmt.Errorf("ATC URL is missing a host")
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	return &Client{
		endpoint: base.JoinPath("attestation-collaterals").String(),
		http:     httpClient,
	}, nil
}

func (c *Client) Fetch(ctx context.Context, request Request) (wire.Response, error) {
	if err := request.Validate(); err != nil {
		return wire.Response{}, err
	}
	body, err := json.Marshal(request)
	if err != nil {
		return wire.Response{}, fmt.Errorf("marshaling collaterals request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return wire.Response{}, fmt.Errorf("building collaterals request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.registryToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.registryToken)
	}

	httpClient := *c.http
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := httpClient.Do(req)
	if err != nil {
		return wire.Response{}, retry.Transport(fmt.Errorf("POST %s: %w", c.endpoint, err))
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil {
		return wire.Response{}, retry.Transient(fmt.Errorf("reading collaterals response: %w", err), 0)
	}
	if len(respBody) > maxResponseSize {
		return wire.Response{}, fmt.Errorf("collaterals response exceeds %d bytes", maxResponseSize)
	}
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("POST %s: %s: %s", c.endpoint, resp.Status, string(respBody))
		if resp.StatusCode == http.StatusBadRequest && strings.TrimSpace(string(respBody)) == assemblyFailureBody {
			err = assemblyFailure{err}
		}
		return wire.Response{}, retry.Status(resp.StatusCode, resp.Header, err)
	}

	response, err := ParseResponse(respBody, wire.FormatV3)
	if err != nil {
		return wire.Response{}, err
	}
	if response.ExpiresAt.IsZero() {
		return wire.Response{}, fmt.Errorf("collaterals response is missing expires_at")
	}
	if !time.Now().Before(response.ExpiresAt) {
		return wire.Response{}, fmt.Errorf("collaterals response is already expired at %s", response.ExpiresAt.Format(time.RFC3339))
	}
	return response, nil
}

func ParseResponse(data []byte, expectedFormat string) (wire.Response, error) {
	var response wire.Response
	if err := json.Unmarshal(data, &response); err != nil {
		return wire.Response{}, fmt.Errorf("parsing collaterals response: %w", err)
	}
	if response.Format != expectedFormat {
		return wire.Response{}, fmt.Errorf("unexpected collaterals format %q", response.Format)
	}
	return response, nil
}
