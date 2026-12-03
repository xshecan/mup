package dataplane

import (
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/protocol"
)

type recordingMap struct {
	name string
	log  *[]string
}

func (m recordingMap) Update(_, _ interface{}, _ ebpf.MapUpdateFlags) error {
	*m.log = append(*m.log, m.name)
	return nil
}

func TestApplyClientSettingsPublishesHealthyStateLast(t *testing.T) {
	t.Parallel()

	var log []string
	maps := configurationMaps{
		client:  recordingMap{name: "client", log: &log},
		groups:  recordingMap{name: "group", log: &log},
		paths:   recordingMap{name: "path", log: &log},
		returns: recordingMap{name: "return", log: &log},
		state:   recordingMap{name: "state", log: &log},
	}
	settings := ClientSettings{
		InstanceNonce: 1,
		AdvertisedIP:  netip.MustParseAddr("192.0.2.10"),
		HealthyMask:   1,
		Groups:        []GroupSettings{{ID: 0, Mode: config.ModeFailover, PathMask: 1}},
		Paths: []PathSettings{{
			DestinationIP: netip.MustParseAddr("198.51.100.1"),
			SourceIP:      netip.MustParseAddr("203.0.113.1"),
			Ifindex:       2,
			ServerPort:    5000,
			Transport:     protocol.TransportUDP,
		}},
	}
	if err := applyClientSettings(maps, settings); err != nil {
		t.Fatalf("applyClientSettings: %v", err)
	}
	if len(log) != 20 {
		t.Fatalf("update count = %d, want 20: %v", len(log), log)
	}
	if log[0] != "state" || log[len(log)-1] != "state" {
		t.Fatalf("state publication order = %v", log)
	}
	if log[1] != "return" || log[2] != "path" {
		t.Fatalf("return IP and path update order = %v", log)
	}
	if log[17] != "group" || log[18] != "client" {
		t.Fatalf("group and client config update order = %v", log)
	}
}

type valueMap struct {
	value interface{}
}

func (m *valueMap) Update(_, value interface{}, _ ebpf.MapUpdateFlags) error {
	m.value = value
	return nil
}

// A full apply writes the router keys of every node and the groups before
// the listeners, so a new listener never names a node without its group or
// key.
func TestApplyClientSettingsWritesTheListenersAfterTheGroups(t *testing.T) {
	t.Parallel()

	var log []string
	keys := &keyMap{values: map[uint32]mupRouterKeyV1{}}
	maps := configurationMaps{
		client:     recordingMap{name: "client", log: &log},
		groups:     recordingMap{name: "group", log: &log},
		paths:      recordingMap{name: "path", log: &log},
		returns:    recordingMap{name: "return", log: &log},
		state:      recordingMap{name: "state", log: &log},
		listeners:  recordingMap{name: "listener", log: &log},
		routerKeys: loggingMap{name: "key", log: &log, next: keys},
	}
	settings := testClientSettings()
	settings.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b11, Routed: true}}
	settings.RouterKeys = map[uint8][32]byte{1: {7}}
	if err := applyClientSettings(maps, settings); err != nil {
		t.Fatalf("applyClientSettings: %v", err)
	}
	var order []string
	for _, name := range log {
		if name == "key" || name == "group" || name == "listener" {
			if len(order) == 0 || order[len(order)-1] != name {
				order = append(order, name)
			}
		}
	}
	if len(order) != 3 || order[0] != "key" || order[1] != "group" || order[2] != "listener" {
		t.Fatalf("update order = %v, want the keys, the groups, then the listeners", order)
	}
	if len(keys.values) != MaxNodes || keys.values[0].Valid != 0 || keys.values[1] != encodeRouterKey([32]byte{7}) {
		t.Fatalf("router keys = %#v", keys.values)
	}
}

type keyMap struct {
	values map[uint32]mupRouterKeyV1
}

func (m *keyMap) Update(key, value interface{}, _ ebpf.MapUpdateFlags) error {
	m.values[key.(uint32)] = value.(mupRouterKeyV1)
	return nil
}

type loggingMap struct {
	name string
	log  *[]string
	next configurationMap
}

func (m loggingMap) Update(key, value interface{}, flags ebpf.MapUpdateFlags) error {
	*m.log = append(*m.log, m.name)
	return m.next.Update(key, value, flags)
}

func TestApplyPathState(t *testing.T) {
	t.Parallel()

	target := &valueMap{}
	if err := applyPathState(target, 0b101, 12); err != nil {
		t.Fatalf("applyPathState: %v", err)
	}
	state, ok := target.value.(mupPathStateV1)
	if !ok || state.HealthyMask != 0b101 || state.Generation != 12 {
		t.Fatalf("state = %#v", target.value)
	}
}
