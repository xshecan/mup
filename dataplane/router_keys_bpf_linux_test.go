//go:build linux

package dataplane

import (
	"math/rand/v2"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/xshecan/mup/protocol"
	"github.com/xshecan/mup/router"
)

// putRouterKey writes one router key slot of the test collection.
func putRouterKey(t *testing.T, collection *ebpf.Collection, slot, node uint8, key [32]byte) {
	t.Helper()
	putMapEntry(t, collection, "router_keys", uint32(slot), encodeRouterKey(node, key))
}

// Node 0 has three router keys: routerKeyA in slot 0 and two more in slots 2
// and 5. Node 1 has routerKeyB in slot 1. An initiation with any key of a
// node goes to that node.
func TestRouterSendsEachKeyOfANodeToThatNode(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(21, 22))
	keyA2 := router.Mac1Key([32]byte{0xa2})
	keyA3 := router.Mac1Key([32]byte{0xa3})
	putRouterKey(t, collection, 2, 0, keyA2)
	putRouterKey(t, collection, 5, 0, keyA3)

	port := uint16(42000)
	for _, key := range [][32]byte{routerKeyA, keyA2, keyA3} {
		result, output := sendPeer(t, collection, port, initiation(random, key))
		assertNode(t, collection, port, result, output, 0)
		port++
	}
	result, output := sendPeer(t, collection, port, initiation(random, routerKeyB))
	assertNode(t, collection, port, result, output, 1)
	assertDrop(t, collection, port+1, initiation(random, router.Mac1Key([32]byte{0xc})), protocol.DropRouterNoMatch)
}

// A key matches only when its node is on the listener: a key of node 2 does
// not match on a listener of nodes 0 and 1, and the key of node 1 does not
// match on a listener of node 0 alone.
func TestRouterKeyOfANodeOffTheListenerDoesNotMatch(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(23, 24))
	keyC := router.Mac1Key([32]byte{0xc})
	putRouterKey(t, collection, 3, 2, keyC)
	assertDrop(t, collection, 42100, initiation(random, keyC), protocol.DropRouterNoMatch)

	key, value, err := encodeListener(ListenerSettings{Port: 51820, NodeMask: 0b01, Routed: true})
	if err != nil {
		t.Fatal(err)
	}
	putMapEntry(t, collection, "client_listeners", key, value)
	assertDrop(t, collection, 42101, initiation(random, routerKeyB), protocol.DropRouterNoMatch)
	result, output := sendPeer(t, collection, 42102, initiation(random, routerKeyA))
	assertNode(t, collection, 42102, result, output, 0)
}

// With every slot full, a key in the last slot still matches, after the
// program has checked the 31 slots before it.
func TestRouterMatchesAKeyInTheLastSlot(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(25, 26))
	for slot := range uint8(MaxRouterKeys - 1) {
		putRouterKey(t, collection, slot, slot%2, router.Mac1Key([32]byte{0x40, slot}))
	}
	last := router.Mac1Key([32]byte{0x41})
	putRouterKey(t, collection, MaxRouterKeys-1, 1, last)

	result, output := sendPeer(t, collection, 42200, initiation(random, last))
	assertNode(t, collection, 42200, result, output, 1)
	result, output = sendPeer(t, collection, 42201, initiation(random, router.Mac1Key([32]byte{0x40, 30})))
	assertNode(t, collection, 42201, result, output, 0)
	assertDrop(t, collection, 42202, initiation(random, routerKeyA), protocol.DropRouterNoMatch)
}

// endpointKey returns the router key slot plus one of the endpoint record of
// a peer on the listener 51820 of routerAdvertised.
func endpointKey(t *testing.T, collection *ebpf.Collection, port uint16) uint8 {
	t.Helper()
	endpoint := mupPeerEndpointKeyV1{
		SourceIp: mustTestWord(t, routerPeer), LocalIp: mustTestWord(t, routerAdvertised),
		SourcePort: port, ListenPort: 51820,
	}
	var forward mupPeerTokenValueV1
	if err := collection.Maps["client_peer_by_endpoint"].Lookup(endpoint, &forward); err != nil {
		t.Fatalf("look up the endpoint record of port %d: %v", port, err)
	}
	return forward.Key
}

// The endpoint record keeps the slot plus one of the key that matched the
// last initiation. A transport packet keeps the key, and a new initiation
// with another key changes it.
func TestRouterRecordsTheKeyOfTheLastInitiation(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(27, 28))
	keyA2 := router.Mac1Key([32]byte{0xa2})
	putRouterKey(t, collection, 5, 0, keyA2)

	for _, step := range []struct {
		payload []byte
		node    uint8
		key     uint8
	}{
		{initiation(random, keyA2), 0, 6},
		{transport(77), 0, 6},
		{initiation(random, routerKeyA), 0, 1},
		{initiation(random, routerKeyB), 1, 2},
		{transport(78), 1, 2},
	} {
		result, output := sendPeer(t, collection, 42300, step.payload)
		assertNode(t, collection, 42300, result, output, step.node)
		if key := endpointKey(t, collection, 42300); key != step.key {
			t.Fatalf("endpoint key = %d, want %d", key, step.key)
		}
	}
}

// A peer of a router bridge also keeps the key of its initiation.
func TestRouterBridgeRecordsTheKeyOfTheInitiation(t *testing.T) {
	collection := routerBridgeCollection(t, bridgeTarget, routerAdvertised)
	defer collection.Close()
	random := rand.New(rand.NewPCG(29, 30))

	message := initiation(random, routerKeyC)
	result, output := sendPeer(t, collection, 42400, message)
	assertBridged(t, collection, 42400, result, output, message)
	if key := endpointKey(t, collection, 42400); key != 3 {
		t.Fatalf("endpoint key = %d, want 3 for slot 2", key)
	}
}
