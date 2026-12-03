package app

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xshecan/mup/api"
)

type fakeClientAPI struct {
	removed int
	mode    string
	group   string
}

func (f *fakeClientAPI) Status() (api.Status, error) {
	return api.Status{Role: api.RoleClient, Client: &api.ClientStatus{Groups: []api.Group{{Server: "alpha", Mode: "failover"}}}}, nil
}

func (f *fakeClientAPI) Paths() ([]api.Path, error) {
	return []api.Path{{ID: 0, Server: "198.51.100.1", Healthy: true}}, nil
}

func (f *fakeClientAPI) AddPath(raw, server string) (api.Path, error) {
	if raw == "bad" {
		return api.Path{}, badRequest(errors.New("path must use IPv4:PORT/udp or /icmp"))
	}
	f.group = server
	return api.Path{ID: 3, Server: "198.51.100.3"}, nil
}

func (f *fakeClientAPI) RemovePath(id int) error {
	if id == 9 {
		return notFound("path %d does not exist", id)
	}
	f.removed = id
	return nil
}

func (f *fakeClientAPI) SetMode(raw, server string) error {
	f.mode = raw
	f.group = server
	return nil
}

func (f *fakeClientAPI) AddEgressPath(raw, server string) (api.Path, error) {
	f.group = server
	return api.Path{ID: 1, Direction: "egress", Server: raw}, nil
}

func (f *fakeClientAPI) AddBridge(raw, server string) (api.Path, error) {
	f.group = server
	return api.Path{ID: 2, Direction: "ingress", Bridge: true, Server: raw}, nil
}

func (f *fakeClientAPI) AddEgressBridge(raw, server string) (api.Path, error) {
	f.group = server
	return api.Path{ID: 4, Direction: "egress", Bridge: true, Server: raw}, nil
}

func (f *fakeClientAPI) RemoveEgressPath(id int) error {
	f.removed = id + 100
	return nil
}

func (f *fakeClientAPI) SetEgressMode(raw, server string) error {
	f.mode = "egress " + raw
	f.group = server
	return nil
}

func (f *fakeClientAPI) Peers() (api.PeerList, error) {
	return api.PeerList{Peers: []api.Peer{{Token: 1}}}, nil
}

func (f *fakeClientAPI) Members() (api.MemberList, error) {
	return api.MemberList{Members: []api.Member{{Direction: "ingress", PathID: 2, Address: "203.0.113.1", Healthy: true}}}, nil
}

type fakeServerAPI struct{}

func (fakeServerAPI) Members() (api.MemberList, error) {
	return api.MemberList{Members: []api.Member{{Client: "192.0.2.10", Direction: "egress", PathID: 1, Address: "198.51.100.1"}}}, nil
}

func (fakeServerAPI) Status() (api.Status, error) {
	return api.Status{Role: api.RoleServer, Server: &api.ServerStatus{Port: 5000}}, nil
}

func (fakeServerAPI) Peers() (api.PeerList, error) {
	return api.PeerList{Routes: []api.Route{{Client: "192.0.2.10", Token: 4}}}, nil
}

func (fakeServerAPI) Reflectors() (api.ReflectorList, error) {
	return api.ReflectorList{}, nil
}

func (fakeServerAPI) Clients() ([]api.RegisteredClient, error) {
	return []api.RegisteredClient{{AdvertisedIP: "192.0.2.10"}}, nil
}

func newTestDaemonClient(t *testing.T, handler http.Handler) *api.DaemonClient {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return api.NewHTTPDaemonClient(server.URL, server.Client())
}

func responseStatus(err error) int {
	var failure *api.ResponseError
	if errors.As(err, &failure) {
		return failure.StatusCode
	}
	return 0
}

func TestClientAPIServesPathsAndMode(t *testing.T) {
	t.Parallel()

	backend := &fakeClientAPI{}
	client := newTestDaemonClient(t, newAPIHandler(backend, nil))
	ctx := context.Background()

	status, err := client.Status(ctx)
	if err != nil || status.Role != api.RoleClient || status.Client.Groups[0].Mode != "failover" {
		t.Fatalf("Status = %#v, %v", status, err)
	}
	added, err := client.AddPath(ctx, "198.51.100.3:5000/udp", "beta")
	if err != nil || added.ID != 3 {
		t.Fatalf("AddPath = %#v, %v", added, err)
	}
	if _, err := client.AddPath(ctx, "bad", ""); responseStatus(err) != http.StatusBadRequest {
		t.Fatalf("AddPath(bad) error = %v, want status 400", err)
	}
	if err := client.DeletePath(ctx, 2); err != nil || backend.removed != 2 {
		t.Fatalf("DeletePath = %v, removed %d", err, backend.removed)
	}
	if err := client.DeletePath(ctx, 9); responseStatus(err) != http.StatusNotFound || err.Error() != "path 9 does not exist" {
		t.Fatalf("DeletePath(9) error = %v", err)
	}
	if backend.group != "beta" {
		t.Fatalf("AddPath group = %q, want beta", backend.group)
	}
	if err := client.SetMode(ctx, "repeater", "gamma"); err != nil || backend.mode != "repeater" || backend.group != "gamma" {
		t.Fatalf("SetMode = %v, mode %q, group %q", err, backend.mode, backend.group)
	}
	if _, err := client.Clients(ctx); responseStatus(err) != http.StatusConflict {
		t.Fatalf("Clients on a client daemon error = %v, want status 409", err)
	}
}

func TestServerAPIRefusesClientCommands(t *testing.T) {
	t.Parallel()

	client := newTestDaemonClient(t, newAPIHandler(nil, fakeServerAPI{}))
	ctx := context.Background()
	if _, err := client.Paths(ctx); responseStatus(err) != http.StatusConflict {
		t.Fatalf("Paths on a server error = %v, want status 409", err)
	}
	if err := client.SetMode(ctx, "repeater", ""); responseStatus(err) != http.StatusConflict {
		t.Fatalf("SetMode on a server error = %v, want status 409", err)
	}
	peers, err := client.Peers(ctx)
	if err != nil || len(peers.Routes) != 1 || peers.Routes[0].Token != 4 {
		t.Fatalf("Peers = %#v, %v", peers, err)
	}
	clients, err := client.Clients(ctx)
	if err != nil || len(clients) != 1 {
		t.Fatalf("Clients = %#v, %v", clients, err)
	}
}

func TestAPIRejectsUnknownRequestFields(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(newAPIHandler(&fakeClientAPI{}, nil))
	t.Cleanup(server.Close)
	request, err := http.NewRequest(http.MethodPut, server.URL+"/v1/mode", strings.NewReader(`{"mode":"repeater","extra":1}`))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", response.StatusCode)
	}
}

func TestAPIRejectsTheOldListenPortField(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(newAPIHandler(&fakeClientAPI{}, nil))
	t.Cleanup(server.Close)
	for _, request := range []struct{ method, path, body string }{
		{http.MethodPut, "/v1/mode", `{"mode":"repeater","listen_port":51820}`},
		{http.MethodPost, "/v1/paths", `{"path":"198.51.100.3:5000/udp","listen_port":51820}`},
	} {
		httpRequest, err := http.NewRequest(request.method, server.URL+request.path, strings.NewReader(request.body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		response, err := server.Client().Do(httpRequest)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s %s with listen_port: status = %d, want 400", request.method, request.path, response.StatusCode)
		}
	}
}

func TestListenUnixReplacesAStaleSocketOnly(t *testing.T) {
	t.Parallel()

	directory, err := os.MkdirTemp("", "mup")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	path := filepath.Join(directory, "c.sock")
	if len(path) > 100 {
		t.Skipf("socket path %q is too long for this platform", path)
	}

	stale, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("create stale socket: %v", err)
	}
	stale.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = stale.Close()

	listener, err := listenUnix(path)
	if err != nil {
		t.Fatalf("listenUnix over a stale socket: %v", err)
	}
	if _, err := listenUnix(path); err == nil {
		t.Fatal("listenUnix took over a live socket")
	}
	_ = listener.Close()

	regular := filepath.Join(directory, "file")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := listenUnix(regular); err == nil {
		t.Fatal("listenUnix replaced a regular file")
	}
}

func TestServeAPIStopsWithTheContext(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveAPI(ctx, "", http.NotFoundHandler()) }()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("serveAPI error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("serveAPI did not stop")
	}
}

type fakeDropResetter struct {
	resets int
	err    error
}

func (f *fakeDropResetter) ResetDrops() error {
	f.resets++
	return f.err
}

func TestDropResetWorksForEveryRole(t *testing.T) {
	t.Parallel()

	drops := &fakeDropResetter{}
	client := newTestDaemonClient(t, withDropReset(newAPIHandler(&fakeClientAPI{}, nil), drops))
	ctx := context.Background()
	if err := client.ResetDrops(ctx); err != nil || drops.resets != 1 {
		t.Fatalf("ResetDrops = %v, resets = %d", err, drops.resets)
	}
	// The other calls still reach the role.
	if status, err := client.Status(ctx); err != nil || status.Role != api.RoleClient {
		t.Fatalf("Status = %#v, %v", status, err)
	}
	drops.err = errors.New("dataplane closed")
	if err := client.ResetDrops(ctx); responseStatus(err) != http.StatusInternalServerError {
		t.Fatalf("ResetDrops error = %v, want status 500", err)
	}
	if _, err := client.Paths(ctx); err != nil {
		t.Fatalf("Paths after a failed reset: %v", err)
	}
}

func TestMembersAPIOnEachRole(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	client := newTestDaemonClient(t, newAPIHandler(&fakeClientAPI{}, nil))
	members, err := client.Members(ctx)
	if err != nil || len(members.Members) != 1 || members.Members[0].Direction != "ingress" || members.Members[0].PathID != 2 {
		t.Fatalf("client Members = %#v, %v", members, err)
	}
	server := newTestDaemonClient(t, newAPIHandler(nil, fakeServerAPI{}))
	members, err = server.Members(ctx)
	if err != nil || len(members.Members) != 1 || members.Members[0].Client != "192.0.2.10" || members.Members[0].Direction != "egress" {
		t.Fatalf("server Members = %#v, %v", members, err)
	}
	bridge := newTestDaemonClient(t, newBridgeAPIHandler(fakeServerAPI{}))
	if _, err := bridge.Members(ctx); responseStatus(err) != http.StatusConflict {
		t.Fatalf("bridge Members error = %v, want status 409", err)
	}
}
