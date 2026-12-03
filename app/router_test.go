package app

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/dataplane"
	"github.com/xshecan/mup/protocol"
)

// routerKey returns a router key that differs for each seed.
func routerKey(seed byte) config.RouterKey {
	var key config.RouterKey
	for index := range key {
		key[index] = seed + byte(index)
	}
	return key
}

// routedGroup returns a server entry without a listen of its own, which its
// peers reach on the router listener.
func routedGroup(t *testing.T, name string, mode config.Mode, paths ...string) config.Group {
	t.Helper()
	group := testGroup(t, 0, mode, paths...)
	group.Name = name
	group.Listen = config.Listen{}
	return group
}

func TestARouterOnlyServerSendsTheRouterPort(t *testing.T) {
	t.Parallel()

	router := &config.Router{
		Listen:  config.Listen{Port: 51900},
		Servers: []config.RouterEntry{{Server: "beta", Key: routerKey(1)}},
	}
	fixture := newRouterFixture(t, router,
		testGroup(t, 51820, config.ModeFailover, "198.51.100.1:5000/udp"),
		routedGroup(t, "beta", config.ModeFailover, "203.0.113.1:6000/udp"),
	)
	if got := fixture.registrations[0].listenPort; got != 51820 {
		t.Fatalf("listen port of server alpha = %d, want its own port 51820", got)
	}
	if got := fixture.registrations[1].listenPort; got != 51900 {
		t.Fatalf("listen port of server beta = %d, want the router port 51900", got)
	}
	status, err := fixture.controller.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	groups := status.Client.Groups
	if len(groups) != 2 {
		t.Fatalf("groups = %#v, want 2", groups)
	}
	if groups[0].Server != "alpha" || groups[0].Listen != "51820" || groups[0].Router || groups[0].WirePort != 51820 {
		t.Fatalf("group alpha = %#v", groups[0])
	}
	if groups[1].Server != "beta" || groups[1].Listen != "" || !groups[1].Router || groups[1].WirePort != 51900 {
		t.Fatalf("group beta = %#v", groups[1])
	}
	if groups[1].Paths != 1 || groups[0].Paths != 1 {
		t.Fatalf("path counts = %d and %d, want 1 and 1", groups[0].Paths, groups[1].Paths)
	}
	added, err := fixture.controller.AddPath("198.51.100.3:6000/udp", "beta")
	if err != nil {
		t.Fatalf("AddPath: %v", err)
	}
	if added.ServerName != "beta" || fixture.registrations[added.ID].listenPort != 51900 {
		t.Fatalf("added path = %#v with listen port %d, want server beta on 51900", added, fixture.registrations[added.ID].listenPort)
	}
}

func TestPeersOnTheRouterListenerNameTheirServer(t *testing.T) {
	t.Parallel()

	router := &config.Router{
		Listen:  config.Listen{Port: 51900},
		Servers: []config.RouterEntry{{Server: "alpha", Key: routerKey(1)}, {Server: "beta", Key: routerKey(2)}},
	}
	fixture := newRouterFixture(t, router,
		routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:5000/udp"),
		routedGroup(t, "beta", config.ModeFailover, "203.0.113.1:6000/udp"),
	)
	local := netip.MustParseAddrPort("192.0.2.10:51900")
	fixture.dataplane.routes = []dataplane.ClientRoute{
		{Token: 1, Local: local, Node: 1},
		{Token: 2, Local: local, Node: 0},
		{Token: 3, Local: local, Node: 1},
	}
	peers, err := fixture.controller.Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	var names []string
	for _, peer := range peers.Peers {
		names = append(names, peer.Server)
	}
	if !slices.Equal(names, []string{"beta", "alpha", "beta"}) {
		t.Fatalf("peer servers = %v, want [beta alpha beta]", names)
	}
	status, err := fixture.controller.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if got := status.Client.Groups; got[0].Peers != 1 || got[1].Peers != 2 {
		t.Fatalf("group peers = %d and %d, want 1 and 2", got[0].Peers, got[1].Peers)
	}
}

// A peer shows the name of the router key slot that it matched. A slot of
// another node, or a slot out of range, shows no name.
func TestPeersOnTheRouterListenerNameTheirKey(t *testing.T) {
	t.Parallel()

	router := &config.Router{
		Listen: config.Listen{Port: 51900},
		Servers: []config.RouterEntry{
			{Server: "alpha", KeyName: "one", Key: routerKey(1)},
			{Server: "beta", Keys: []config.RouterKey{routerKey(2), routerKey(3)}, KeyNames: []string{"two", ""}},
		},
	}
	fixture := newRouterFixture(t, router,
		routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:5000/udp"),
		routedGroup(t, "beta", config.ModeFailover, "203.0.113.1:6000/udp"),
	)
	local := netip.MustParseAddrPort("192.0.2.10:51900")
	fixture.dataplane.routes = []dataplane.ClientRoute{
		{Token: 1, Local: local, Node: 0, Key: 1},
		{Token: 2, Local: local, Node: 1, Key: 2},
		{Token: 3, Local: local, Node: 1, Key: 3},
		{Token: 4, Local: local, Node: 1, Key: 1},
		{Token: 5, Local: local, Node: 1, Key: 9},
		{Token: 6, Local: local, Node: 0},
	}
	peers, err := fixture.controller.Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	var names []string
	for _, peer := range peers.Peers {
		names = append(names, peer.Key)
	}
	if !slices.Equal(names, []string{"one", "two", "", "", "", ""}) {
		t.Fatalf("peer keys = %q, want [one two and four empty names]", names)
	}
}

func TestTwoServersOnTheRouterShareOneEgressSocket(t *testing.T) {
	t.Parallel()

	router := &config.Router{
		Listen:  config.Listen{Port: 51900},
		Servers: []config.RouterEntry{{Server: "alpha", Key: routerKey(1)}, {Server: "beta", Key: routerKey(2)}},
	}
	alpha := routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:9000/udp")
	beta := routedGroup(t, "beta", config.ModeFailover, "198.51.100.2:9000/udp")
	for index, group := range []*config.Group{&alpha, &beta} {
		egress, err := config.ParsePath([]string{"198.51.100.1:9100/udp", "198.51.100.2:9100/udp"}[index])
		if err != nil {
			t.Fatalf("ParsePath: %v", err)
		}
		group.EgressPaths = []config.Path{egress}
	}
	appConfig := config.App{Client: &config.Client{AdvertisedIP: netip.MustParseAddr("192.0.2.10"), Groups: []config.Group{alpha, beta}}, Router: router}
	if err := appConfig.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	plan, err := buildPlan(appConfig, 42, fakeResolver{catchAll: 2})
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	fake := &fakeClientDataplane{paths: map[int]dataplane.PathSettings{}, groups: map[uint8]dataplane.GroupSettings{}}
	controls := &fakeControls{registrations: map[int]pathRegistration{}}
	controller := newClientController(*appConfig.Client, router, *plan.client, fake, fakeResolver{catchAll: 2}, controls, time.Unix(100, 0), discardLogger)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := controller.start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	if len(controls.listened) != 1 || !slices.Equal(controls.listened[0].listenPorts, []uint16{51900}) {
		t.Fatalf("egress listens = %#v, want the router port once", controls.listened)
	}
	for slot, registration := range controls.registrations {
		if registration.listenPort != 51900 {
			t.Fatalf("path %d sends the listen port %d, want 51900", slot, registration.listenPort)
		}
	}
}

func TestBuildPlanPutsTheRouterServersOnOneRoutedListener(t *testing.T) {
	t.Parallel()

	appConfig := config.App{
		Client: &config.Client{
			AdvertisedIP: netip.MustParseAddr("192.0.2.10"),
			Groups: []config.Group{
				routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:5000/udp"),
				testGroup(t, 51821, config.ModeFailover, "198.51.100.2:5000/udp"),
				routedGroup(t, "gamma", config.ModeRepeater, "198.51.100.3:5000/udp"),
			},
		},
		Router: &config.Router{
			Listen:  config.Listen{Port: 51900},
			Servers: []config.RouterEntry{{Server: "gamma", Key: routerKey(3)}, {Server: "alpha", Key: routerKey(1)}},
		},
	}
	if err := appConfig.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	plan, err := buildPlan(appConfig, 42, fakeResolver{catchAll: 2})
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	wantListeners := []dataplane.ListenerSettings{
		{Port: 51900, NodeMask: 0b101, Routed: true},
		{Port: 51821, NodeMask: 0b010},
	}
	if !slices.Equal(plan.client.Listeners, wantListeners) {
		t.Fatalf("listeners = %#v, want %#v", plan.client.Listeners, wantListeners)
	}
	// The slots follow the order of the router entries.
	wantKeys := []dataplane.RouterKeySettings{{Node: 2, Key: routerKey(3)}, {Node: 0, Key: routerKey(1)}}
	if !slices.Equal(plan.client.RouterKeys, wantKeys) {
		t.Fatalf("router keys = %v, want %v", plan.client.RouterKeys, wantKeys)
	}
	for index, group := range plan.client.Groups {
		if group.ID != uint8(index) {
			t.Fatalf("group %d has ID %d", index, group.ID)
		}
	}
}

func TestBuildPlanWithoutARouterWritesNoRouterKeys(t *testing.T) {
	t.Parallel()

	client := config.Client{
		AdvertisedIP: netip.MustParseAddr("192.0.2.10"),
		Groups:       []config.Group{testGroup(t, 51820, config.ModeFailover, "198.51.100.1:5000/udp")},
	}
	plan, err := buildPlan(config.App{Client: &client}, 42, fakeResolver{catchAll: 2})
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	if want := []dataplane.ListenerSettings{{Port: 51820, NodeMask: 0b1}}; !slices.Equal(plan.client.Listeners, want) {
		t.Fatalf("listeners = %#v, want %#v", plan.client.Listeners, want)
	}
	if len(plan.client.RouterKeys) != 0 {
		t.Fatalf("router keys = %v, want none", plan.client.RouterKeys)
	}
}

func TestDropsNameTheRouterReasons(t *testing.T) {
	t.Parallel()

	var snapshot dataplane.StatsSnapshot
	snapshot.Drops[protocol.DropRouterNoMatch] = 3
	snapshot.Drops[protocol.DropRouterUnknown] = 5
	counts := map[string]uint64{}
	for _, drop := range apiDrops(snapshot) {
		counts[drop.Name] = drop.Count
	}
	if counts["ROUTER_NO_MATCH"] != 3 || counts["ROUTER_UNKNOWN"] != 5 {
		t.Fatalf("drops = %v, want ROUTER_NO_MATCH 3 and ROUTER_UNKNOWN 5", counts)
	}
}

func TestTwoRouterOnlyServersCannotShareAServerAtRuntime(t *testing.T) {
	t.Parallel()

	router := &config.Router{
		Listen: config.Listen{Port: 51900},
		Servers: []config.RouterEntry{
			{Server: "alpha", Key: routerKey(1)},
			{Server: "beta", Key: routerKey(2)},
		},
	}
	fixture := newRouterFixture(t, router,
		routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:5000/udp"),
		routedGroup(t, "beta", config.ModeFailover, "203.0.113.1:6000/udp"),
	)
	if _, err := fixture.controller.AddPath("198.51.100.1:7000/udp", "beta"); err == nil || !strings.Contains(err.Error(), "listen port 51900") {
		t.Fatalf("AddPath on the server of alpha = %v, want a listen port clash", err)
	}
	if _, err := fixture.controller.AddPath("198.51.100.3:7000/udp", "beta"); err != nil {
		t.Fatalf("AddPath on another server: %v", err)
	}
}

// A server with three router keys, from a repeated entry and a key list, and
// a server with one key: the plan writes four slots with the node of each key
// and one routed listener for both servers.
func TestBuildPlanWritesASlotForEachRouterKey(t *testing.T) {
	t.Parallel()

	router := &config.Router{
		Listen: config.Listen{Port: 51900},
		Servers: []config.RouterEntry{
			{Server: "alpha", Key: routerKey(1)},
			{Server: "beta", Key: routerKey(4)},
			{Server: "alpha", Keys: []config.RouterKey{routerKey(2), routerKey(3)}},
		},
	}
	appConfig := config.App{
		Client: &config.Client{
			AdvertisedIP: netip.MustParseAddr("192.0.2.10"),
			Groups: []config.Group{
				routedGroup(t, "alpha", config.ModeFailover, "198.51.100.1:5000/udp"),
				routedGroup(t, "beta", config.ModeFailover, "198.51.100.2:5000/udp"),
			},
		},
		Router: router,
	}
	if err := appConfig.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	plan, err := buildPlan(appConfig, 42, fakeResolver{catchAll: 2})
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	wantKeys := []dataplane.RouterKeySettings{
		{Node: 0, Key: routerKey(1)}, {Node: 1, Key: routerKey(4)}, {Node: 0, Key: routerKey(2)}, {Node: 0, Key: routerKey(3)},
	}
	if !slices.Equal(plan.client.RouterKeys, wantKeys) {
		t.Fatalf("router keys = %v, want %v", plan.client.RouterKeys, wantKeys)
	}
	if want := []dataplane.ListenerSettings{{Port: 51900, NodeMask: 0b11, Routed: true}}; !slices.Equal(plan.client.Listeners, want) {
		t.Fatalf("listeners = %#v, want %#v", plan.client.Listeners, want)
	}

	fixture := newRouterFixture(t, router, appConfig.Client.Groups...)
	status, err := fixture.controller.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	groups := status.Client.Groups
	if len(groups) != 2 || !groups[0].Router || groups[0].RouterKeys != 3 || !groups[1].Router || groups[1].RouterKeys != 1 {
		t.Fatalf("groups = %#v, want 3 router keys for alpha and 1 for beta", groups)
	}
}
