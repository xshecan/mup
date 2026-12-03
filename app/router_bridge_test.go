package app

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/dataplane"
)

var (
	bridgeLocal  = netip.MustParseAddrPort("127.0.0.1:51830")
	bridgeHost   = netip.MustParseAddrPort("192.0.2.10:51831")
	bridgeRemote = netip.MustParseAddrPort("198.51.100.9:51820")
)

// routerBridgeApp returns a client with the server alpha on the router, the
// server beta on its own listen, and three router bridges: one on loopback,
// one on an address of this host, and one on another host.
func routerBridgeApp(t *testing.T) config.App {
	t.Helper()
	appConfig := config.App{
		Client: &config.Client{
			AdvertisedIP: netip.MustParseAddr("192.0.2.10"),
			Groups: []config.Group{
				routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:5000/udp"),
				testGroup(t, 51821, config.ModeFailover, "198.51.100.2:5000/udp"),
			},
		},
		Router: &config.Router{
			Listen: config.Listen{Port: 51900},
			Servers: []config.RouterEntry{
				{Bridge: bridgeLocal, Key: routerKey(2)},
				{Server: "alpha", Key: routerKey(1)},
				{Bridge: bridgeRemote, Key: routerKey(3)},
				{Bridge: bridgeHost, Key: routerKey(4)},
			},
		},
	}
	if err := appConfig.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return appConfig
}

// routerBridgeResolver routes the servers on interface 2, the remote bridge
// on interface 7 from 192.0.2.10, and the address 192.0.2.10 of this host from
// itself. The loopback is interface 1.
func routerBridgeResolver() fakeResolver {
	host := netip.MustParseAddr("192.0.2.10")
	return fakeResolver{
		routes: map[string]route{
			"198.51.100.1%": {source: host, ifindex: 2},
			"198.51.100.2%": {source: host, ifindex: 2},
			"198.51.100.9%": {source: host, ifindex: 7},
			"192.0.2.10%":   {source: host, ifindex: 2},
		},
		up:       []int{1, 2},
		loopback: 1,
	}
}

func TestBuildPlanGivesRouterBridgesTheNodesAfterTheServers(t *testing.T) {
	t.Parallel()

	plan, err := buildPlan(routerBridgeApp(t), 42, routerBridgeResolver())
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	client := plan.client
	if len(client.Groups) != 2 || client.Groups[0].ID != 0 || client.Groups[1].ID != 1 {
		t.Fatalf("groups = %#v, want the two servers only", client.Groups)
	}
	wantListeners := []dataplane.ListenerSettings{
		{Port: 51900, NodeMask: 0b11101, Routed: true},
		{Port: 51821, NodeMask: 0b00010},
	}
	if !slices.Equal(client.Listeners, wantListeners) {
		t.Fatalf("listeners = %#v, want %#v", client.Listeners, wantListeners)
	}
	wantKeys := []dataplane.RouterKeySettings{
		{Node: 2, Key: routerKey(2)}, {Node: 0, Key: routerKey(1)}, {Node: 3, Key: routerKey(3)}, {Node: 4, Key: routerKey(4)},
	}
	if !slices.Equal(client.RouterKeys, wantKeys) {
		t.Fatalf("router keys = %v, want %v", client.RouterKeys, wantKeys)
	}
	host := netip.MustParseAddr("192.0.2.10")
	wantBridges := map[uint8]dataplane.RouterBridgeSettings{
		// A loopback target takes 127.0.0.1 and the loopback interface.
		2: {Target: bridgeLocal, Source: netip.MustParseAddr("127.0.0.1"), Ifindex: 1},
		3: {Target: bridgeRemote, Source: host, Ifindex: 7},
		// A target on an address of this host leaves through loopback too.
		4: {Target: bridgeHost, Source: host, Ifindex: 1},
	}
	if !maps.Equal(client.RouterBridges, wantBridges) {
		t.Fatalf("router bridges = %#v, want %#v", client.RouterBridges, wantBridges)
	}
	if !slices.Equal(plan.attachIfindexes, []int{1, 2, 7}) {
		t.Fatalf("attach interfaces = %v, want 1, 2 and 7", plan.attachIfindexes)
	}
	if len(client.Paths) != 2 {
		t.Fatalf("paths = %d, want 2: a router bridge has no paths", len(client.Paths))
	}
}

func TestBuildPlanFailsWithoutARouteToARouterBridge(t *testing.T) {
	t.Parallel()

	resolver := routerBridgeResolver()
	resolver.loopback = 0
	if _, err := buildPlan(routerBridgeApp(t), 42, resolver); err == nil {
		t.Fatal("buildPlan without a loopback interface succeeded")
	}
	resolver = routerBridgeResolver()
	delete(resolver.routes, "198.51.100.9%")
	if _, err := buildPlan(routerBridgeApp(t), 42, resolver); err == nil {
		t.Fatal("buildPlan without a route to the remote bridge succeeded")
	}
}

func TestStatusAndPeersNameTheRouterBridges(t *testing.T) {
	t.Parallel()

	appConfig := routerBridgeApp(t)
	plan, err := buildPlan(appConfig, 42, routerBridgeResolver())
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	fake := &fakeClientDataplane{paths: map[int]dataplane.PathSettings{}, groups: map[uint8]dataplane.GroupSettings{}}
	controls := &fakeControls{registrations: map[int]pathRegistration{}}
	controller := newClientController(*appConfig.Client, appConfig.Router, *plan.client, fake, routerBridgeResolver(), controls, time.Unix(100, 0), discardLogger)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := controller.start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	// A router bridge registers nothing.
	if len(controls.registrations) != 2 {
		t.Fatalf("registrations = %d, want one for each server path", len(controls.registrations))
	}

	local := netip.MustParseAddrPort("192.0.2.10:51900")
	fake.routes = []dataplane.ClientRoute{
		{Token: 1, Local: local, Node: 2},
		{Token: 2, Local: local, Node: 0},
		{Token: 3, Local: local, Node: 3},
		{Token: 4, Local: local, Node: 2},
	}
	peers, err := controller.Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	var names []string
	for _, peer := range peers.Peers {
		names = append(names, peer.Server)
	}
	if want := []string{"bridge 127.0.0.1:51830", "alpha", "bridge 198.51.100.9:51820", "bridge 127.0.0.1:51830"}; !slices.Equal(names, want) {
		t.Fatalf("peer servers = %v, want %v", names, want)
	}

	status, err := controller.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	bridges := status.Client.RouterBridges
	if len(bridges) != 3 {
		t.Fatalf("router bridges = %#v, want 3", bridges)
	}
	if b := bridges[0]; b.Name != "bridge 127.0.0.1:51830" || b.Target != "127.0.0.1:51830" || b.Source != "127.0.0.1" || b.RouterKeys != 1 || b.Peers != 2 {
		t.Fatalf("local bridge = %#v", b)
	}
	if b := bridges[1]; b.Name != "bridge 198.51.100.9:51820" || b.Source != "192.0.2.10" || b.Peers != 1 {
		t.Fatalf("remote bridge = %#v", b)
	}
	if b := bridges[2]; b.Name != "bridge 192.0.2.10:51831" || b.Peers != 0 {
		t.Fatalf("host bridge = %#v", b)
	}
	if groups := status.Client.Groups; len(groups) != 2 || groups[0].Peers != 1 {
		t.Fatalf("groups = %#v, want the two servers and one peer on alpha", groups)
	}

	// A command that picks a server refuses a router bridge, by its name or
	// by its target.
	for _, name := range []string{"bridge 127.0.0.1:51830", "127.0.0.1:51830"} {
		_, err := controller.AddPath("198.51.100.3:5000/udp", name)
		var apiErr *apiError
		if !errors.As(err, &apiErr) || apiErr.status != http.StatusBadRequest {
			t.Fatalf("AddPath on %q = %v, want a bad request", name, err)
		}
		if err := controller.SetMode("repeater", name); err == nil {
			t.Fatalf("SetMode on %q succeeded", name)
		}
	}
}

// A client without router bridges reports none.
func TestStatusWithoutRouterBridges(t *testing.T) {
	t.Parallel()

	fixture := newGroupsFixture(t, testGroup(t, 51820, config.ModeFailover, "198.51.100.1:5000/udp"))
	status, err := fixture.controller.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.Client.RouterBridges != nil {
		t.Fatalf("router bridges = %#v, want none", status.Client.RouterBridges)
	}
}
