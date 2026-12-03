package dataplane

import (
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"
)

func testRouterBridge(target string) RouterBridgeSettings {
	return RouterBridgeSettings{Target: netip.MustParseAddrPort(target), Source: netip.MustParseAddr("127.0.0.1"), Ifindex: 1}
}

func TestEncodeRouterBridge(t *testing.T) {
	t.Parallel()

	key, value, err := encodeRouterBridge(RouterBridgeSettings{
		Target: netip.MustParseAddrPort("198.51.100.9:51830"), Source: netip.MustParseAddr("192.0.2.10"), Ifindex: 3,
	})
	if err != nil {
		t.Fatalf("encodeRouterBridge: %v", err)
	}
	if nativeIPv4Bytes(key.Ip) != [4]byte{198, 51, 100, 9} || key.Port != 51830 || key.Padding != 0 {
		t.Fatalf("key = %#v", key)
	}
	if value.TargetIp != key.Ip || nativeIPv4Bytes(value.SourceIp) != [4]byte{192, 0, 2, 10} || value.TargetPort != 51830 ||
		value.Ifindex != 3 || value.Valid != 1 || value.targetKey() != key {
		t.Fatalf("value = %#v", value)
	}
	for name, bridge := range map[string]RouterBridgeSettings{
		"no port":      {Target: netip.MustParseAddrPort("198.51.100.9:0"), Source: netip.MustParseAddr("192.0.2.10"), Ifindex: 3},
		"IPv6 target":  {Target: netip.MustParseAddrPort("[2001:db8::1]:51830"), Source: netip.MustParseAddr("192.0.2.10"), Ifindex: 3},
		"zero target":  {Target: netip.MustParseAddrPort("0.0.0.0:51830"), Source: netip.MustParseAddr("192.0.2.10"), Ifindex: 3},
		"no source":    {Target: netip.MustParseAddrPort("198.51.100.9:51830"), Ifindex: 3},
		"no interface": {Target: netip.MustParseAddrPort("198.51.100.9:51830"), Source: netip.MustParseAddr("192.0.2.10")},
	} {
		if _, _, err := encodeRouterBridge(bridge); err == nil {
			t.Errorf("%s: encodeRouterBridge succeeded", name)
		}
	}
}

func TestEncodeClientSettingsChecksRouterBridges(t *testing.T) {
	t.Parallel()

	// Node 2 has a router bridge and no group, so the routed listener can
	// name it.
	settings := testClientSettings()
	settings.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b111, Routed: true}}
	settings.RouterBridges = map[uint8]RouterBridgeSettings{2: testRouterBridge("127.0.0.1:51830")}
	if _, _, _, _, err := encodeClientSettings(settings); err != nil {
		t.Fatalf("valid router bridge: %v", err)
	}

	tests := map[string]func(*ClientSettings){
		"bridge and group on one node": func(s *ClientSettings) {
			s.RouterBridges = map[uint8]RouterBridgeSettings{1: testRouterBridge("127.0.0.1:51830")}
		},
		"node out of range": func(s *ClientSettings) {
			s.RouterBridges = map[uint8]RouterBridgeSettings{MaxNodes: testRouterBridge("127.0.0.1:51830")}
		},
		"same target": func(s *ClientSettings) {
			s.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b1111, Routed: true}}
			s.RouterBridges = map[uint8]RouterBridgeSettings{2: testRouterBridge("127.0.0.1:51830"), 3: testRouterBridge("127.0.0.1:51830")}
		},
		"invalid bridge": func(s *ClientSettings) {
			s.RouterBridges = map[uint8]RouterBridgeSettings{2: {Target: netip.MustParseAddrPort("127.0.0.1:51830")}}
		},
		"bridge on an unrouted listener": func(s *ClientSettings) {
			s.Listeners = []ListenerSettings{{Port: 51821, NodeMask: 0b100}}
		},
		"listener node without a group or a bridge": func(s *ClientSettings) {
			s.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b1111, Routed: true}}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			changed := settings
			change(&changed)
			if _, _, _, _, err := encodeClientSettings(changed); err == nil {
				t.Fatal("encodeClientSettings unexpectedly succeeded")
			}
		})
	}
}

// A full apply writes the router bridge of every node, an empty one for a
// node without a bridge, and the target of each bridge, before the listeners.
func TestApplyClientSettingsWritesTheRouterBridges(t *testing.T) {
	t.Parallel()

	var log []string
	bridges := newFakeMap()
	targets := newFakeMap()
	maps := configurationMaps{
		client:              recordingMap{name: "client", log: &log},
		groups:              recordingMap{name: "group", log: &log},
		paths:               recordingMap{name: "path", log: &log},
		returns:             recordingMap{name: "return", log: &log},
		state:               recordingMap{name: "state", log: &log},
		listeners:           recordingMap{name: "listener", log: &log},
		routerBridges:       loggingMap{name: "bridge", log: &log, next: bridges},
		routerBridgeTargets: loggingMap{name: "target", log: &log, next: targets},
	}
	settings := testClientSettings()
	settings.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b101, Routed: true}}
	bridge := testRouterBridge("127.0.0.1:51830")
	settings.RouterBridges = map[uint8]RouterBridgeSettings{2: bridge}
	if err := applyClientSettings(maps, settings); err != nil {
		t.Fatalf("applyClientSettings: %v", err)
	}
	key, value, _ := encodeRouterBridge(bridge)
	if len(bridges.values) != MaxNodes || bridges.values[uint32(2)] != value || bridges.values[uint32(0)] != (mupRouterBridgeV1{}) {
		t.Fatalf("router bridges = %#v", bridges.values)
	}
	if len(targets.values) != 1 || targets.values[key] != uint32(2) {
		t.Fatalf("router bridge targets = %#v", targets.values)
	}
	lastBridge, firstListener := -1, -1
	for index, name := range log {
		if name == "bridge" {
			lastBridge = index
		}
		if name == "listener" && firstListener < 0 {
			firstListener = index
		}
	}
	if lastBridge < 0 || firstListener < lastBridge {
		t.Fatalf("update order = %v, want the bridges before the listeners", log)
	}
}

func TestSetRouterBridgeKeepsTheTargetsInStep(t *testing.T) {
	t.Parallel()

	bridges := newFakeMap()
	targets := newFakeMap()
	for node := range uint32(MaxNodes) {
		bridges.values[node] = mupRouterBridgeV1{}
	}
	first := testRouterBridge("127.0.0.1:51830")
	second := testRouterBridge("127.0.0.1:51831")
	firstKey, _, _ := encodeRouterBridge(first)
	secondKey, secondValue, _ := encodeRouterBridge(second)

	if err := setRouterBridge(bridges, targets, 3, first); err != nil {
		t.Fatalf("setRouterBridge: %v", err)
	}
	if targets.values[firstKey] != uint32(3) {
		t.Fatalf("targets = %#v", targets.values)
	}
	// Another node cannot take the target of node 3.
	if err := setRouterBridge(bridges, targets, 4, first); err == nil {
		t.Fatal("setRouterBridge took the target of another node")
	}
	// A new target of node 3 replaces its old target.
	if err := setRouterBridge(bridges, targets, 3, second); err != nil {
		t.Fatalf("setRouterBridge: %v", err)
	}
	if _, ok := targets.values[firstKey]; ok || targets.values[secondKey] != uint32(3) || bridges.values[uint32(3)] != secondValue {
		t.Fatalf("after a move: bridges %#v targets %#v", bridges.values, targets.values)
	}
	if err := setRouterBridge(bridges, targets, MaxNodes, first); err == nil {
		t.Fatal("setRouterBridge took a node out of range")
	}
	if err := clearRouterBridge(bridges, targets, 3); err != nil {
		t.Fatalf("clearRouterBridge: %v", err)
	}
	if len(targets.values) != 0 || bridges.values[uint32(3)] != (mupRouterBridgeV1{}) {
		t.Fatalf("after a clear: bridges %#v targets %#v", bridges.values, targets.values)
	}
	// A node without a bridge clears without an error.
	if err := clearRouterBridge(bridges, targets, 5); err != nil {
		t.Fatalf("clearRouterBridge of a node without a bridge: %v", err)
	}
	// The free target can go to another node now.
	if err := setRouterBridge(bridges, targets, 4, first); err != nil || targets.values[firstKey] != uint32(4) {
		t.Fatalf("setRouterBridge on a free target = %v, targets %#v", err, targets.values)
	}
}

// fakeMap is a map in memory with the lookup, update, and delete of a BPF
// map.
type fakeMap struct {
	values map[interface{}]interface{}
}

func newFakeMap() *fakeMap {
	return &fakeMap{values: map[interface{}]interface{}{}}
}

func (m *fakeMap) Lookup(key, valueOut interface{}) error {
	value, ok := m.values[key]
	if !ok {
		return ebpf.ErrKeyNotExist
	}
	switch out := valueOut.(type) {
	case *uint32:
		*out = value.(uint32)
	case *mupRouterBridgeV1:
		*out = value.(mupRouterBridgeV1)
	}
	return nil
}

func (m *fakeMap) Update(key, value interface{}, _ ebpf.MapUpdateFlags) error {
	m.values[key] = value
	return nil
}

func (m *fakeMap) Delete(key interface{}) error {
	if _, ok := m.values[key]; !ok {
		return ebpf.ErrKeyNotExist
	}
	delete(m.values, key)
	return nil
}
