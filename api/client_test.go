package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestClientTalksOverAUnixSocket(t *testing.T) {
	t.Parallel()

	directory, err := os.MkdirTemp("", "mup")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "s.sock")
	if len(socket) > 100 {
		t.Skipf("socket path %q is too long for this platform", socket)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(Status{Role: RoleServer, Server: &ServerStatus{Port: 5000}})
	})
	mux.HandleFunc("PUT /v1/mode", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(Error{Error: "the daemon runs as a server"})
	})
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	client := NewDaemonClient(socket)
	status, err := client.Status(context.Background())
	if err != nil || status.Role != RoleServer || status.Server.Port != 5000 {
		t.Fatalf("Status = %#v, %v", status, err)
	}
	err = client.SetMode(context.Background(), "repeater", "")
	var response *ResponseError
	if !errors.As(err, &response) || response.StatusCode != http.StatusConflict || response.Message != "the daemon runs as a server" {
		t.Fatalf("SetMode error = %#v", err)
	}
}

func TestRequestsNameTheGroupByServer(t *testing.T) {
	t.Parallel()

	var bodies []map[string]any
	mux := http.NewServeMux()
	record := func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		bodies = append(bodies, body)
		_ = json.NewEncoder(w).Encode(Path{ID: 1, ServerName: "beta"})
	}
	mux.HandleFunc("POST /v1/paths", record)
	mux.HandleFunc("PUT /v1/mode", record)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	client := NewHTTPDaemonClient(server.URL, server.Client())
	ctx := context.Background()
	if _, err := client.AddPath(ctx, "192.0.2.1:5000/udp", "beta"); err != nil {
		t.Fatalf("AddPath: %v", err)
	}
	if _, err := client.AddEgressPath(ctx, "192.0.2.1:5001/udp", "beta"); err != nil {
		t.Fatalf("AddEgressPath: %v", err)
	}
	if _, err := client.AddBridge(ctx, "192.0.2.2:5002/udp", "beta", true); err != nil {
		t.Fatalf("AddBridge: %v", err)
	}
	if err := client.SetMode(ctx, "repeater", "beta"); err != nil {
		t.Fatalf("SetMode: %v", err)
	}
	if err := client.SetEgressMode(ctx, "balancer", "beta"); err != nil {
		t.Fatalf("SetEgressMode: %v", err)
	}
	if len(bodies) != 5 {
		t.Fatalf("requests = %d, want 5", len(bodies))
	}
	for index, body := range bodies {
		if body["server"] != "beta" {
			t.Errorf("request %d server = %v, want beta: %v", index, body["server"], body)
		}
		if _, ok := body["listen_port"]; ok {
			t.Errorf("request %d has listen_port: %v", index, body)
		}
	}
}
