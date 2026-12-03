package app

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/dataplane"
	"github.com/xshecan/mup/protocol"
)

type fakeResolver struct {
	routes   map[string]route
	up       []int
	catchAll int
	loopback int
	macs     map[int]net.HardwareAddr
}

type route struct {
	source  netip.Addr
	ifindex int
}

func (r fakeResolver) Resolve(destination netip.Addr, interfaceName string) (netip.Addr, int, error) {
	if r.catchAll != 0 {
		return netip.Addr{}, r.catchAll, nil
	}
	returnRoute := r.routes[destination.String()+"%"+interfaceName]
	return returnRoute.source, returnRoute.ifindex, nil
}

func (r fakeResolver) UpInterfaceIndexes() ([]int, error) {
	return append([]int(nil), r.up...), nil
}

func (r fakeResolver) HardwareAddr(ifindex int) (net.HardwareAddr, error) {
	return r.macs[ifindex], nil
}

func (r fakeResolver) LoopbackIndex() (int, error) {
	if r.loopback == 0 {
		return 0, errors.New("no loopback interface is up")
	}
	return r.loopback, nil
}

func TestBuildClientPlan(t *testing.T) {
	t.Parallel()

	resolver := fakeResolver{
		routes: map[string]route{
			"198.51.100.1%eth9": {source: netip.MustParseAddr("203.0.113.2"), ifindex: 9},
			"198.51.100.2%":     {source: netip.MustParseAddr("203.0.113.3"), ifindex: 7},
		},
		up: []int{2, 7, 9, 2},
	}
	plan, err := buildPlan(config.App{Client: &config.Client{
		AdvertisedIP: netip.MustParseAddr("192.0.2.10"),
		Groups: []config.Group{
			{Name: "alpha", Listen: config.Listen{Port: 51820}, Mode: config.ModeFailover, Paths: []config.Path{
				{Server: netip.MustParseAddr("198.51.100.1"), ServerPort: 5000, Transport: protocol.TransportUDP, Interface: "eth9"},
			}},
			{Name: "beta", Listen: config.Listen{Port: 51821}, Mode: config.ModeRepeater, Paths: []config.Path{
				{Server: netip.MustParseAddr("198.51.100.2"), ServerPort: 6000, Transport: protocol.TransportICMP, ReturnIP: netip.MustParseAddr("198.18.18.1")},
			}},
		},
	}}, 42, resolver)
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	if plan.client == nil || plan.server != nil || plan.client.InstanceNonce != 42 {
		t.Fatalf("unexpected role plan: %#v", plan)
	}
	if got := plan.client.Paths[0].SourceIP; got != netip.MustParseAddr("192.0.2.10") {
		t.Fatalf("client path source = %v, want advertised IP", got)
	}
	if got := plan.attachIfindexes; len(got) != 3 || got[0] != 2 || got[1] != 7 || got[2] != 9 {
		t.Fatalf("attach indexes = %v, want [2 7 9]", got)
	}
	if plan.client.HealthyMask != 0b11 {
		t.Fatalf("healthy mask = %#b, want 0b11", plan.client.HealthyMask)
	}
	want := []dataplane.GroupSettings{
		{ID: 0, Mode: config.ModeFailover, PathMask: 0b01},
		{ID: 1, Mode: config.ModeRepeater, PathMask: 0b10},
	}
	if !slices.Equal(plan.client.Groups, want) {
		t.Fatalf("groups = %#v, want %#v", plan.client.Groups, want)
	}
	if got := plan.client.Paths[1]; got.ServerPort != 6000 || got.Priority != 1 || got.Ifindex != 7 || got.ReturnIP != netip.MustParseAddr("198.18.18.1") {
		t.Fatalf("second path = %#v", got)
	}
}

func TestBuildServerPlan(t *testing.T) {
	t.Parallel()

	resolver := fakeResolver{
		routes: map[string]route{
			"198.18.14.185%": {source: netip.MustParseAddr("192.0.2.5"), ifindex: 4},
		},
		up: []int{2, 4},
	}
	plan, err := buildPlan(config.App{Server: &config.Server{
		Port:   config.SinglePort(5000),
		Target: netip.MustParseAddrPort("198.18.14.185:51820"),
	}}, 0, resolver)
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	if plan.server == nil || plan.server.SourceIP != netip.MustParseAddr("192.0.2.5") ||
		plan.server.Ifindex != 4 {
		t.Fatalf("server plan = %#v", plan.server)
	}
}

func TestBuildServerPlanDeliversLocalTargetThroughLoopback(t *testing.T) {
	t.Parallel()

	resolver := fakeResolver{
		routes: map[string]route{
			"192.0.2.5%":     {source: netip.MustParseAddr("192.0.2.5"), ifindex: 4},
			"198.18.14.185%": {source: netip.MustParseAddr("192.0.2.5"), ifindex: 4},
		},
		up:       []int{2, 4},
		loopback: 1,
	}
	for _, test := range []struct {
		target      string
		wantIfindex int
		wantAttach  []int
	}{
		{target: "192.0.2.5:51820", wantIfindex: 1, wantAttach: []int{1, 2, 4}},
		{target: "198.18.14.185:51820", wantIfindex: 4, wantAttach: []int{2, 4}},
	} {
		plan, err := buildPlan(config.App{Server: &config.Server{
			Port:   config.SinglePort(5000),
			Target: netip.MustParseAddrPort(test.target),
		}}, 0, resolver)
		if err != nil {
			t.Fatalf("buildPlan(%s): %v", test.target, err)
		}
		if plan.server.Ifindex != test.wantIfindex || plan.server.SourceIP != netip.MustParseAddr("192.0.2.5") {
			t.Fatalf("server plan for %s = %#v, want ifindex %d", test.target, plan.server, test.wantIfindex)
		}
		if !slices.Equal(plan.attachIfindexes, test.wantAttach) {
			t.Fatalf("attach indexes for %s = %v, want %v", test.target, plan.attachIfindexes, test.wantAttach)
		}
	}
}

func TestBuildServerPlanTargetIngress(t *testing.T) {
	t.Parallel()

	mac := net.HardwareAddr{0xbc, 0x24, 0x11, 0xac, 0x91, 0x92}
	resolver := fakeResolver{
		routes: map[string]route{
			"198.18.3.6%":   {source: netip.MustParseAddr("198.18.3.6"), ifindex: 2},
			"198.51.100.7%": {source: netip.MustParseAddr("198.18.3.6"), ifindex: 2},
			"198.18.3.66%":  {source: netip.MustParseAddr("198.18.3.66"), ifindex: 3},
		},
		up:       []int{2, 3},
		loopback: 1,
		macs:     map[int]net.HardwareAddr{2: mac},
	}
	plan, err := buildPlan(config.App{Server: &config.Server{
		Port:          config.PortRange{First: 9000, Last: 9999},
		Target:        netip.MustParseAddrPort("198.18.3.6:51820"),
		TargetIngress: true,
	}}, 0, resolver)
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	// The target stays on its own interface, not on loopback.
	if plan.server.Ifindex != 2 || plan.server.IngressIfindex != 2 || plan.server.IngressMAC.String() != mac.String() {
		t.Fatalf("server plan = %#v, want ingress delivery on ifindex 2", plan.server)
	}
	if !slices.Equal(plan.attachIfindexes, []int{2, 3}) {
		t.Fatalf("attach indexes = %v, want [2 3]", plan.attachIfindexes)
	}

	_, err = buildPlan(config.App{Server: &config.Server{
		Port:          config.SinglePort(9000),
		Target:        netip.MustParseAddrPort("198.51.100.7:51820"),
		TargetIngress: true,
	}}, 0, resolver)
	if err == nil {
		t.Fatal("ingress delivery to a target on another host was accepted")
	}
	_, err = buildPlan(config.App{Server: &config.Server{
		Port:          config.SinglePort(9000),
		Target:        netip.MustParseAddrPort("198.18.3.66:51820"),
		TargetIngress: true,
	}}, 0, resolver)
	if err == nil {
		t.Fatal("ingress delivery on an interface without an Ethernet address was accepted")
	}
}

func TestBuildClientPlanAcceptsRepeater(t *testing.T) {
	t.Parallel()

	resolver := fakeResolver{
		routes: map[string]route{
			"198.51.100.1%": {source: netip.MustParseAddr("203.0.113.2"), ifindex: 2},
		},
		up: []int{2},
	}
	plan, err := buildPlan(config.App{Client: &config.Client{
		AdvertisedIP: netip.MustParseAddr("192.0.2.10"),
		Groups: []config.Group{{Name: "alpha", Listen: config.Listen{Port: 51820}, Mode: config.ModeRepeater, Paths: []config.Path{{
			Server:     netip.MustParseAddr("198.51.100.1"),
			ServerPort: 5000,
			Transport:  protocol.TransportUDP,
		}}}},
	}}, 42, resolver)
	if err != nil {
		t.Fatalf("buildPlan: %v", err)
	}
	if plan.client == nil || plan.client.Groups[0].Mode != config.ModeRepeater {
		t.Fatalf("client plan = %#v, want repeater mode", plan.client)
	}
}
