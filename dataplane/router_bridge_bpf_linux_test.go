//go:build linux

package dataplane

import (
	"bytes"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/xshecan/mup/protocol"
	"github.com/xshecan/mup/router"
)

var (
	routerKeyC   = router.Mac1Key([32]byte{0xc})
	bridgeTarget = netip.MustParseAddrPort("198.51.100.80:51830")
	// bridgeIfindex is the interface of the route to bridgeTarget.
	bridgeIfindex = 5
)

// routerBridgeCollection loads the client of routerClientCollection with a
// third node: node 2 has the router key of routerKeyC and the router bridge
// to target from source, and no group. All three nodes are on the routed
// listener of any address on port 51820.
func routerBridgeCollection(t *testing.T, target netip.AddrPort, source netip.Addr) *ebpf.Collection {
	t.Helper()
	collection := routerClientCollection(t, true)
	putMapEntry(t, collection, "router_keys", uint32(2), encodeRouterKey(2, routerKeyC))
	key, value, err := encodeListener(ListenerSettings{Port: 51820, NodeMask: 0b111, Routed: true})
	if err != nil {
		t.Fatal(err)
	}
	putMapEntry(t, collection, "client_listeners", key, value)
	if err := setRouterBridge(collection.Maps["router_bridges"], collection.Maps["router_bridge_by_target"], 2,
		RouterBridgeSettings{Target: target, Source: source, Ifindex: bridgeIfindex}); err != nil {
		t.Fatalf("setRouterBridge: %v", err)
	}
	return collection
}

// endpointToken returns the token and the node of the endpoint record of a
// peer on the listener 51820 of routerAdvertised.
func endpointToken(t *testing.T, collection *ebpf.Collection, peer netip.Addr, port uint16) (uint32, uint8) {
	t.Helper()
	endpoint := mupPeerEndpointKeyV1{
		SourceIp: mustTestWord(t, peer), LocalIp: mustTestWord(t, routerAdvertised),
		SourcePort: port, ListenPort: 51820,
	}
	var forward mupPeerTokenValueV1
	if err := collection.Maps["client_peer_by_endpoint"].Lookup(endpoint, &forward); err != nil {
		t.Fatalf("look up the endpoint record of port %d: %v", port, err)
	}
	return forward.PeerToken, forward.Node
}

// assertBridged checks that a peer packet from port went to the target of the
// router bridge from the source and the bridge port of the token of the peer,
// with valid checksums and the WireGuard bytes of payload. It returns the
// token.
func assertBridged(t *testing.T, collection *ebpf.Collection, port uint16, result uint32, output, payload []byte) uint32 {
	t.Helper()
	if result != tcActRedirect {
		t.Fatalf("return value = %d, want the redirect to the router bridge", int32(result))
	}
	token, node := endpointToken(t, collection, routerPeer, port)
	if node != 2 {
		t.Fatalf("endpoint node = %d, want the bridge node 2", node)
	}
	assertUDPHeader(t, output, routerAdvertised, bridgeTarget.Addr(), uint16(RouterBridgePortBase+token), bridgeTarget.Port())
	if !bytes.Equal(output[14+20+8:], payload) {
		t.Fatal("the router bridge changed the WireGuard bytes")
	}
	return token
}

func TestRouterBridgeSendsThePeersOfItsNodeToItsTarget(t *testing.T) {
	collection := routerBridgeCollection(t, bridgeTarget, routerAdvertised)
	defer collection.Close()
	random := rand.New(rand.NewPCG(21, 22))

	message := initiation(random, routerKeyC)
	result, output := sendPeer(t, collection, 40000, message)
	token := assertBridged(t, collection, 40000, result, output, message)
	// A later transport packet of the endpoint takes the same port.
	message = transport(77)
	result, output = sendPeer(t, collection, 40000, message)
	if again := assertBridged(t, collection, 40000, result, output, message); again != token {
		t.Fatalf("token of the transport packet = %d, want %d", again, token)
	}

	// The reply of the target goes back to the peer from the router listen
	// address.
	reply := transport(99)
	reply[20] = 0x5a
	result, output = runProgram(t, collection, "mup_client_ingress",
		wireGuardFrame(bridgeTarget.Addr(), routerAdvertised, bridgeTarget.Port(), uint16(RouterBridgePortBase+token), reply))
	if result != tcActRedirect {
		t.Fatalf("reply: return value = %d, want the redirect to the peer", int32(result))
	}
	assertUDPHeader(t, output, routerAdvertised, routerPeer, 51820, 40000)
	if !bytes.Equal(output[14+20+8:], reply) {
		t.Fatal("the reply lost its WireGuard bytes")
	}

	// An initiation with the key of a server still goes to the server group.
	result, output = sendPeer(t, collection, 40001, initiation(random, routerKeyA))
	assertNode(t, collection, 40001, result, output, 0)
}

// A handshake response of the target teaches the router its sender index, so
// a transport packet of the peer from a new endpoint goes to the bridge.
func TestRouterBridgeLearnsTheIndexOfTheTarget(t *testing.T) {
	collection := routerBridgeCollection(t, bridgeTarget, routerAdvertised)
	defer collection.Close()
	random := rand.New(rand.NewPCG(23, 24))

	message := initiation(random, routerKeyC)
	result, output := sendPeer(t, collection, 40000, message)
	token := assertBridged(t, collection, 40000, result, output, message)

	response := make([]byte, 92)
	response[0] = 2
	binary.LittleEndian.PutUint32(response[4:8], 0x5eed4321)
	result, output = runProgram(t, collection, "mup_client_ingress",
		wireGuardFrame(bridgeTarget.Addr(), routerAdvertised, bridgeTarget.Port(), uint16(RouterBridgePortBase+token), response))
	if result != tcActRedirect {
		t.Fatalf("handshake response: return value = %d, want the redirect", int32(result))
	}
	assertUDPHeader(t, output, routerAdvertised, routerPeer, 51820, 40000)
	var node uint32
	if err := collection.Maps["router_index_node"].Lookup(uint32(0x5eed4321), &node); err != nil || node != 2 {
		t.Fatalf("router index node = %d (%v), want 2", node, err)
	}

	message = transport(0x5eed4321)
	result, output = sendPeer(t, collection, 40100, message)
	if moved := assertBridged(t, collection, 40100, result, output, message); moved == token {
		t.Fatalf("the new endpoint took the token %d of the old one", moved)
	}
}

// The program takes no reply from another source, and drops a reply to the
// port of a token of another node or of no peer.
func TestRouterBridgeTakesOnlyTheRepliesOfItsTarget(t *testing.T) {
	collection := routerBridgeCollection(t, bridgeTarget, routerAdvertised)
	defer collection.Close()
	random := rand.New(rand.NewPCG(25, 26))

	message := initiation(random, routerKeyC)
	result, output := sendPeer(t, collection, 40000, message)
	token := assertBridged(t, collection, 40000, result, output, message)
	result, output = sendPeer(t, collection, 40001, initiation(random, routerKeyA))
	assertNode(t, collection, 40001, result, output, 0)
	serverToken, _ := endpointToken(t, collection, routerPeer, 40001)

	port := uint16(RouterBridgePortBase + token)
	for name, frame := range map[string][]byte{
		"another address": wireGuardFrame(netip.MustParseAddr("198.51.100.81"), routerAdvertised, bridgeTarget.Port(), port, transport(1)),
		"another port":    wireGuardFrame(bridgeTarget.Addr(), routerAdvertised, bridgeTarget.Port()+1, port, transport(1)),
		"another local":   wireGuardFrame(bridgeTarget.Addr(), netip.MustParseAddr("192.0.2.51"), bridgeTarget.Port(), port, transport(1)),
	} {
		if result, _ := runProgram(t, collection, "mup_client_ingress", frame); result != tcxNext {
			t.Fatalf("reply from %s: return value = %d, want TCX_NEXT", name, int32(result))
		}
	}
	for name, port := range map[string]uint16{
		"token of a server node": uint16(RouterBridgePortBase + serverToken),
		"token of no peer":       uint16(RouterBridgePortBase + 4000),
	} {
		before := dropCount(t, collection, protocol.DropRouteMiss)
		result, _ := runProgram(t, collection, "mup_client_ingress",
			wireGuardFrame(bridgeTarget.Addr(), routerAdvertised, bridgeTarget.Port(), port, transport(1)))
		if after := dropCount(t, collection, protocol.DropRouteMiss); result != tcActShot || after != before+1 {
			t.Fatalf("reply to the %s: return value = %d, ROUTE_MISS %d to %d, want a drop", name, int32(result), before, after)
		}
	}
}

// A forwarded packet to a local target comes back on loopback. With the
// target on the router port, the router listener would take it again, so the
// loop guard passes it to the next program.
func TestRouterBridgeLoopGuard(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	target := netip.AddrPortFrom(loopback, 51820)
	collection := routerBridgeCollection(t, target, loopback)
	defer collection.Close()
	random := rand.New(rand.NewPCG(27, 28))

	result, output := sendPeer(t, collection, 40000, initiation(random, routerKeyC))
	if result != tcActRedirect {
		t.Fatalf("return value = %d, want the redirect", int32(result))
	}
	token, _ := endpointToken(t, collection, routerPeer, 40000)
	assertUDPHeader(t, output, loopback, loopback, uint16(RouterBridgePortBase+token), 51820)
	routes, err := countEntries[mupPeerEndpointKeyV1, mupPeerTokenValueV1](collection.Maps["client_peer_by_endpoint"], "routes")
	if err != nil {
		t.Fatal(err)
	}
	if result, _ := runProgram(t, collection, "mup_client_ingress", output); result != tcxNext {
		t.Fatalf("forwarded packet on loopback: return value = %d, want TCX_NEXT", int32(result))
	}
	if after, _ := countEntries[mupPeerEndpointKeyV1, mupPeerTokenValueV1](collection.Maps["client_peer_by_endpoint"], "routes"); after != routes {
		t.Fatalf("the forwarded packet made a route: %d to %d", routes, after)
	}
	// From another source, the same packet is a peer of the router.
	other := append([]byte(nil), output...)
	copy(other[14+12:14+16], routerPeer.AsSlice())
	binary.BigEndian.PutUint16(other[14+10:14+12], 0)
	binary.BigEndian.PutUint16(other[14+10:14+12], onesComplement(other[14:14+20], 0))
	udp := other[14+20:]
	binary.BigEndian.PutUint16(udp[6:8], 0)
	binary.BigEndian.PutUint16(udp[6:8], onesComplement(udp, pseudoHeaderSum(other[14:])))
	if result, _ := runProgram(t, collection, "mup_client_ingress", other); result != tcActRedirect {
		t.Fatalf("peer packet to the router port: return value = %d, want the redirect", int32(result))
	}
}

// A target on this host answers from a local socket, so its reply on
// loopback can have a partial checksum: the pseudo-header sum alone. The
// reply keeps it partial, with the sum of its new addresses.
func TestRouterBridgeKeepsAPartialReplyPartial(t *testing.T) {
	collection := routerBridgeCollection(t, bridgeTarget, routerAdvertised)
	defer collection.Close()
	random := rand.New(rand.NewPCG(29, 30))

	message := initiation(random, routerKeyC)
	result, output := sendPeer(t, collection, 40000, message)
	token := assertBridged(t, collection, 40000, result, output, message)

	frame := wireGuardFrame(bridgeTarget.Addr(), routerAdvertised, bridgeTarget.Port(), uint16(RouterBridgePortBase+token), transport(5))
	ip := frame[14:]
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[6:8], ^onesComplement(nil, pseudoHeaderSum(ip)))
	result, output = runProgram(t, collection, "mup_client_ingress", frame)
	if result != tcActRedirect {
		t.Fatalf("return value = %d, want the redirect", int32(result))
	}
	ip = output[14:]
	udp = ip[20:]
	if got, want := binary.BigEndian.Uint16(udp[6:8]), ^onesComplement(nil, pseudoHeaderSum(ip)); got != want {
		t.Fatalf("UDP checksum = %#04x, want the partial sum %#04x", got, want)
	}
	if onesComplement(ip[:20], 0) != 0 || binary.BigEndian.Uint16(udp[0:2]) != 51820 || binary.BigEndian.Uint16(udp[2:4]) != 40000 {
		t.Fatal("the partial reply has a wrong header")
	}
}

// The forward and the reply redirect to the interface of their record: a
// bridge without an interface drops the packet.
func TestRouterBridgeRedirectsToTheBridgeInterface(t *testing.T) {
	collection := routerBridgeCollection(t, bridgeTarget, routerAdvertised)
	defer collection.Close()
	random := rand.New(rand.NewPCG(31, 32))

	var bridge mupRouterBridgeV1
	if err := collection.Maps["router_bridges"].Lookup(uint32(2), &bridge); err != nil || bridge.Ifindex != uint32(bridgeIfindex) {
		t.Fatalf("router bridge = %#v (%v)", bridge, err)
	}
	bridge.Ifindex = 0
	putMapEntry(t, collection, "router_bridges", uint32(2), bridge)
	if result, _ := sendPeer(t, collection, 40000, initiation(random, routerKeyC)); result != tcActShot {
		t.Fatalf("return value = %d, want a drop without an interface", int32(result))
	}
	// Without a bridge, the node has no path.
	putMapEntry(t, collection, "router_bridges", uint32(2), mupRouterBridgeV1{})
	before := dropCount(t, collection, protocol.DropNoPath)
	result, _ := sendPeer(t, collection, 40001, initiation(random, routerKeyC))
	if after := dropCount(t, collection, protocol.DropNoPath); result != tcActShot || after != before+1 {
		t.Fatalf("return value = %d, NO_PATH %d to %d, want a drop", int32(result), before, after)
	}
}
