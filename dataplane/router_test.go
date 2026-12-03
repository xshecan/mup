package dataplane

import (
	"net/netip"
	"testing"

	"github.com/xshecan/mup/router"
)

func TestEncodeListener(t *testing.T) {
	t.Parallel()

	key, value, err := encodeListener(ListenerSettings{Port: 51820, NodeMask: 0b100})
	if err != nil || key != (mupClientListenerKeyV1{Port: 51820}) || value != (mupClientListenerV1{NodeMask: 0b100}) {
		t.Fatalf("any address = %#v %#v %v", key, value, err)
	}
	key, _, err = encodeListener(ListenerSettings{IP: netip.MustParseAddr("0.0.0.0"), Port: 51820, NodeMask: 1})
	if err != nil || key.LocalIp != 0 {
		t.Fatalf("0.0.0.0 = %#v %v, want any address", key, err)
	}
	key, value, err = encodeListener(ListenerSettings{IP: netip.MustParseAddr("192.0.2.10"), Port: 51820, NodeMask: 0b11, Routed: true})
	if err != nil || nativeIPv4Bytes(key.LocalIp) != [4]byte{192, 0, 2, 10} || value != (mupClientListenerV1{NodeMask: 0b11, Routed: 1}) {
		t.Fatalf("routed listener = %#v %#v %v", key, value, err)
	}
	for name, listener := range map[string]ListenerSettings{
		"zero port":             {NodeMask: 1},
		"no node":               {Port: 51820},
		"two nodes, not routed": {Port: 51820, NodeMask: 0b11},
		"IPv6 address":          {IP: netip.MustParseAddr("2001:db8::1"), Port: 51820, NodeMask: 1},
		"IPv6 any address":      {IP: netip.IPv6Unspecified(), Port: 51820, NodeMask: 1},
	} {
		if _, _, err := encodeListener(listener); err == nil {
			t.Errorf("%s: encodeListener succeeded", name)
		}
	}
}

func TestEncodeClientSettingsRejectsInvalidListeners(t *testing.T) {
	t.Parallel()

	tests := map[string]func(*ClientSettings){
		"duplicate listener": func(s *ClientSettings) {
			s.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 1}, {IP: netip.IPv4Unspecified(), Port: 51820, NodeMask: 2}}
		},
		"node without a group": func(s *ClientSettings) {
			s.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b101, Routed: true}}
		},
		"router key out of range": func(s *ClientSettings) { s.RouterKeys = map[uint8][32]byte{MaxNodes: {}} },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			settings := testClientSettings()
			change(&settings)
			if _, _, _, _, err := encodeClientSettings(settings); err == nil {
				t.Fatal("encodeClientSettings unexpectedly succeeded")
			}
		})
	}
	settings := testClientSettings()
	settings.Listeners = []ListenerSettings{{Port: 51820, NodeMask: 0b11, Routed: true}, {IP: netip.MustParseAddr("192.0.2.10"), Port: 51820, NodeMask: 1}}
	settings.RouterKeys = map[uint8][32]byte{0: {1}, 1: {2}}
	if _, _, _, _, err := encodeClientSettings(settings); err != nil {
		t.Fatalf("valid listeners: %v", err)
	}
}

func TestEncodeRouterKeyHoldsTheStateAfterTheKeyBlock(t *testing.T) {
	t.Parallel()

	key := router.Mac1Key([32]byte{1, 2, 3})
	encoded := encodeRouterKey(key)
	if encoded.Valid != 1 || encoded.H != router.Mac1State(key) {
		t.Fatalf("router key = %#v", encoded)
	}
	if err := applyRouterKey(&valueMap{}, MaxNodes, key); err == nil {
		t.Fatal("applyRouterKey took a node out of range")
	}
	cleared := &valueMap{}
	if err := clearRouterKey(cleared, 3); err != nil || cleared.value != (mupRouterKeyV1{}) {
		t.Fatalf("clearRouterKey = %#v %v", cleared.value, err)
	}
}
