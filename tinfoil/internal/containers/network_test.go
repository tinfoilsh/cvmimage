package containers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"sync"
	"testing"

	"github.com/moby/moby/client"
)

var dockerAPIVersionPrefix = regexp.MustCompile(`^/v[0-9.]+`)

func TestEnsureNetworkMatchesExactName(t *testing.T) {
	const declared = "cafe"
	for _, test := range []struct {
		name        string
		inspected   string
		wantCreated []string
	}{
		{name: "found under its own name", inspected: declared},
		{name: "missing", wantCreated: []string{declared}},
		{name: "another network found by an ID prefix", inspected: "other", wantCreated: []string{declared}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var mu sync.Mutex
			var created []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				path := dockerAPIVersionPrefix.ReplaceAllString(r.URL.Path, "")
				switch {
				case r.Method == http.MethodGet && path == "/networks/"+declared && test.inspected != "":
					json.NewEncoder(w).Encode(map[string]string{"Name": test.inspected, "Id": declared + "0123456789ab"})
				case r.Method == http.MethodPost && path == "/networks/create":
					var request struct{ Name string }
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					mu.Lock()
					created = append(created, request.Name)
					mu.Unlock()
					json.NewEncoder(w).Encode(map[string]string{"Id": "created"})
				default:
					w.WriteHeader(http.StatusNotFound)
					json.NewEncoder(w).Encode(map[string]string{"message": "no such network"})
				}
			}))
			defer server.Close()

			cli, err := client.New(client.WithHost("tcp://" + server.Listener.Addr().String()))
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			if err := ensureNetwork(context.Background(), cli, declared); err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if !slices.Equal(created, test.wantCreated) {
				t.Fatalf("created networks = %v, want %v", created, test.wantCreated)
			}
		})
	}
}
