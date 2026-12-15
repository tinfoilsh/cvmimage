package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"

	envelope "github.com/tinfoilsh/tinfoil-go/verify/document"
)

const (
	noAttestationFD      = -1
	localAttestationPath = attestationPath
)

func inheritedAttestationListener(fd int) (net.Listener, error) {
	if fd == noAttestationFD {
		return nil, nil
	}
	if fd < 0 {
		return nil, fmt.Errorf("invalid attestation listener descriptor %d", fd)
	}
	file := os.NewFile(uintptr(fd), "attestation-listener")
	if file == nil {
		return nil, fmt.Errorf("invalid attestation listener descriptor %d", fd)
	}
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, fmt.Errorf("opening attestation listener: %w", err)
	}
	unixListener, ok := listener.(*net.UnixListener)
	if !ok || listener.Addr().Network() != "unix" {
		listener.Close()
		return nil, fmt.Errorf("attestation listener must be a Unix stream socket")
	}
	unixListener.SetUnlinkOnClose(false)
	return unixListener, nil
}

// attestationSocketKey marks the context of a request that arrived over the
// attestation socket. No public request can set it.
type attestationSocketKey struct{}

func fromAttestationSocket(r *http.Request) bool {
	return r.Context().Value(attestationSocketKey{}) != nil
}

func newLocalAttestationHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case localAttestationPath, attestationV3Path, attestationV3Path + "/", attestationLocalPath:
		default:
			writeAPIError(w, errNotFound)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		nonces := query["nonce"]
		if err != nil || len(query) != 1 || len(nonces) != 1 || len(nonces[0]) != hex.EncodedLen(envelope.NonceSize) || r.ContentLength != 0 {
			writeAPIError(w, errInvalidNonce)
			return
		}
		if _, err := hex.DecodeString(nonces[0]); err != nil {
			writeAPIError(w, errInvalidNonce)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), attestationSocketKey{}, true)))
	})
}

func serveWithAttestation(ctx context.Context, public *http.Server, listener net.Listener) error {
	if listener == nil {
		return serveUntilShutdown(ctx, public)
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	local := &http.Server{
		ReadHeaderTimeout: shimReadHeaderTimeout,
		ReadTimeout:       shimReadHeaderTimeout,
		IdleTimeout:       shimIdleTimeout,
		Handler:           newLocalAttestationHandler(public.Handler),
	}
	done := make(chan error, 1)
	go func() {
		done <- serveLocalAttestation(ctx, local, listener)
		cancel()
	}()
	publicErr := serveUntilShutdown(ctx, public)
	cancel()
	return errors.Join(publicErr, <-done)
}

func serveLocalAttestation(ctx context.Context, server *http.Server, listener net.Listener) error {
	return serveHTTPUntilShutdown(ctx, server, func() error { return server.Serve(listener) }, attestationDrain)
}
