//go:build linux

package dataplane

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/xshecan/mup/protocol"
	"github.com/xshecan/mup/router"
)

var (
	routerAdvertised = netip.MustParseAddr("192.0.2.50")
	routerPeer       = netip.MustParseAddr("203.0.113.70")
	// routerServers holds the server of the path of each node: node N sends on
	// path slot N to routerServers[N].
	routerServers = [2]netip.Addr{netip.MustParseAddr("198.51.100.60"), netip.MustParseAddr("198.51.100.61")}
	routerKeyA    = router.Mac1Key([32]byte{0xa})
	routerKeyB    = router.Mac1Key([32]byte{0xb})
)

// putTestListener writes a listener of any local address on port without
// routing, with node as its one node.
func putTestListener(t *testing.T, collection *ebpf.Collection, port uint16, node uint8) {
	t.Helper()
	key, value, err := encodeListener(ListenerSettings{Port: port, NodeMask: 1 << node})
	if err != nil {
		t.Fatal(err)
	}
	putMapEntry(t, collection, "client_listeners", key, value)
}

// routerClientCollection loads a client with two nodes on listener 51820:
// router key slot 0 has routerKeyA for node 0, and slot 1 has routerKeyB for
// node 1. Node N
// has one UDP path on slot N to routerServers[N] at port 9000 + N. Tokens 1
// to 200 are free.
func routerClientCollection(t *testing.T, routed bool) *ebpf.Collection {
	t.Helper()
	collection := loadTestCollection(t)
	advertised := mustTestWord(t, routerAdvertised)
	putMapEntry(t, collection, "client_config", uint32(0), mupClientConfigV1{InstanceNonce: 7, AdvertisedIp: advertised})
	for node := range uint32(2) {
		putMapEntry(t, collection, "path_groups", node, mupPathGroupV1{PathMask: 1 << node})
		putMapEntry(t, collection, "path_config", node, mupPathConfigV1{
			DestinationIp: mustTestWord(t, routerServers[node]), SourceIp: advertised,
			Ifindex: 1, ServerPort: uint16(9000 + node), Transport: uint8(protocol.TransportUDP),
		})
	}
	putMapEntry(t, collection, "path_state", uint32(0), mupPathStateV1{HealthyMask: 0b11})
	putMapEntry(t, collection, "router_keys", uint32(0), encodeRouterKey(0, routerKeyA))
	putMapEntry(t, collection, "router_keys", uint32(1), encodeRouterKey(1, routerKeyB))
	listener := ListenerSettings{Port: 51820, NodeMask: 0b11, Routed: true}
	if !routed {
		listener = ListenerSettings{Port: 51820, NodeMask: 0b10}
	}
	key, value, err := encodeListener(listener)
	if err != nil {
		t.Fatal(err)
	}
	putMapEntry(t, collection, "client_listeners", key, value)
	for token := range uint32(200) {
		if err := collection.Maps["free_peer_tokens"].Update(nil, token+1, ebpf.UpdateAny); err != nil {
			t.Fatalf("push a peer token: %v", err)
		}
	}
	return collection
}

// wireGuardFrame builds an IPv4 UDP frame with a WireGuard payload and valid
// checksums.
func wireGuardFrame(source, destination netip.Addr, sourcePort, destinationPort uint16, payload []byte) []byte {
	frame := make([]byte, 14+20+8+len(payload))
	frame[12], frame[13] = 0x08, 0x00
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = protocol.IPProtocolUDP
	copy(ip[12:16], source.AsSlice())
	copy(ip[16:20], destination.AsSlice())
	binary.BigEndian.PutUint16(ip[10:12], onesComplement(ip[:20], 0))
	udp := ip[20:]
	binary.BigEndian.PutUint16(udp[0:2], sourcePort)
	binary.BigEndian.PutUint16(udp[2:4], destinationPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], onesComplement(udp, pseudoHeaderSum(ip)))
	return frame
}

// initiation returns a handshake initiation with random bytes and the mac1 of
// key.
func initiation(random *rand.Rand, key [32]byte) []byte {
	message := make([]byte, protocol.HandshakeInitiationLength)
	for index := 4; index < len(message); index++ {
		message[index] = byte(random.Uint32())
	}
	message[0] = 1
	mac := router.Mac1(key, message)
	copy(message[116:132], mac[:])
	return message
}

// transport returns a transport message to the receiver index.
func transport(receiver uint32) []byte {
	message := make([]byte, 48)
	message[0] = 4
	binary.LittleEndian.PutUint32(message[4:8], receiver)
	return message
}

// sendPeer sends a peer packet from source port port to the listener and
// returns the program result and the output frame.
func sendPeer(t *testing.T, collection *ebpf.Collection, port uint16, payload []byte) (uint32, []byte) {
	t.Helper()
	return runProgram(t, collection, "mup_client_ingress", wireGuardFrame(routerPeer, routerAdvertised, port, 51820, payload))
}

// assertNode checks that a peer packet went to the server of node, and that
// the endpoint record of the peer names node in both of its entries.
func assertNode(t *testing.T, collection *ebpf.Collection, port uint16, result uint32, output []byte, node uint8) {
	t.Helper()
	if result != tcActRedirect {
		t.Fatalf("return value = %d, want the redirect to node %d", int32(result), node)
	}
	if destination := netip.AddrFrom4([4]byte(output[14+16 : 14+20])); destination != routerServers[node] {
		t.Fatalf("destination = %s, want the server %s of node %d", destination, routerServers[node], node)
	}
	endpoint := mupPeerEndpointKeyV1{
		SourceIp: mustTestWord(t, routerPeer), LocalIp: mustTestWord(t, routerAdvertised),
		SourcePort: port, ListenPort: 51820,
	}
	var forward mupPeerTokenValueV1
	if err := collection.Maps["client_peer_by_endpoint"].Lookup(endpoint, &forward); err != nil {
		t.Fatalf("look up the endpoint record: %v", err)
	}
	var reverse mupPeerEndpointValueV1
	if err := collection.Maps["client_endpoint_by_token"].Lookup(forward.PeerToken, &reverse); err != nil {
		t.Fatalf("look up the token record: %v", err)
	}
	if forward.Node != node || reverse.Node != node {
		t.Fatalf("endpoint record nodes = %d and %d, want %d", forward.Node, reverse.Node, node)
	}
}

// assertDrop sends a peer packet and checks that the program drops it with
// reason.
func assertDrop(t *testing.T, collection *ebpf.Collection, port uint16, payload []byte, reason protocol.DropReason) {
	t.Helper()
	before := dropCount(t, collection, reason)
	result, _ := sendPeer(t, collection, port, payload)
	if after := dropCount(t, collection, reason); result != tcActShot || after != before+1 {
		t.Fatalf("return value = %d, %s drops %d to %d, want a drop", int32(result), reason, before, after)
	}
}

func TestRouterSendsEachInitiationToTheNodeOfItsMac1(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(1, 2))

	result, output := sendPeer(t, collection, 40000, initiation(random, routerKeyA))
	assertNode(t, collection, 40000, result, output, 0)
	result, output = sendPeer(t, collection, 40001, initiation(random, routerKeyB))
	assertNode(t, collection, 40001, result, output, 1)
	// The transport packets of a known endpoint follow its record.
	result, output = sendPeer(t, collection, 40000, transport(77))
	assertNode(t, collection, 40000, result, output, 0)
	result, output = sendPeer(t, collection, 40001, transport(78))
	assertNode(t, collection, 40001, result, output, 1)
}

func TestRouterMovesAnEndpointToTheNodeOfANewInitiation(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(3, 4))

	result, output := sendPeer(t, collection, 40000, initiation(random, routerKeyA))
	assertNode(t, collection, 40000, result, output, 0)
	result, output = sendPeer(t, collection, 40000, initiation(random, routerKeyB))
	assertNode(t, collection, 40000, result, output, 1)
	result, output = sendPeer(t, collection, 40000, transport(77))
	assertNode(t, collection, 40000, result, output, 1)
}

func TestRouterDropsAnInitiationOfNoNode(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(5, 6))

	assertDrop(t, collection, 40000, initiation(random, router.Mac1Key([32]byte{0xc})), protocol.DropRouterNoMatch)
	// An empty slot matches nothing, even with the mac1 of its old key.
	putMapEntry(t, collection, "router_keys", uint32(1), mupRouterKeyV1{})
	assertDrop(t, collection, 40000, initiation(random, routerKeyB), protocol.DropRouterNoMatch)
	if count, err := countEntries[mupPeerEndpointKeyV1, mupPeerTokenValueV1](collection.Maps["client_peer_by_endpoint"], "routes"); err != nil || count != 0 {
		t.Fatalf("endpoint records = %d (%v), want none", count, err)
	}
}

// A handshake response that node 1 sends to a peer teaches the router its
// sender index, so a transport packet of the peer from a new endpoint goes to
// node 1. An index that no response named is dropped.
func TestRouterLearnsTheIndexOfAHandshakeResponse(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(7, 8))

	result, output := sendPeer(t, collection, 40000, initiation(random, routerKeyB))
	assertNode(t, collection, 40000, result, output, 1)
	token := binary.BigEndian.Uint32(output[14+20+8:]) & 0xffffff

	response := make([]byte, 92)
	response[0] = 2
	response[1], response[2], response[3] = byte(token>>16), byte(token>>8), byte(token)
	binary.LittleEndian.PutUint32(response[4:8], 0x5eed1234)
	result, output = runProgram(t, collection, "mup_client_ingress", wireGuardFrame(routerServers[1], routerAdvertised, 9001, 51820, response))
	if result != tcActRedirect {
		t.Fatalf("handshake response: return value = %d, want the redirect", int32(result))
	}
	assertUDPHeader(t, output, routerAdvertised, routerPeer, 51820, 40000)
	var node uint32
	if err := collection.Maps["router_index_node"].Lookup(uint32(0x5eed1234), &node); err != nil || node != 1 {
		t.Fatalf("router index node = %d (%v), want 1", node, err)
	}

	result, output = sendPeer(t, collection, 40100, transport(0x5eed1234))
	assertNode(t, collection, 40100, result, output, 1)
	assertDrop(t, collection, 40101, transport(0x5eed1235), protocol.DropRouterUnknown)
	// A handshake response from an unknown endpoint has no index to follow.
	fromPeer := append([]byte(nil), response...)
	fromPeer[1], fromPeer[2], fromPeer[3] = 0, 0, 0
	assertDrop(t, collection, 40102, fromPeer, protocol.DropRouterUnknown)
}

// A listener without routing sends every peer to its one node, without a
// look at the mac1, and learns no index.
func TestUnroutedListenerSendsEachPeerToItsNode(t *testing.T) {
	collection := routerClientCollection(t, false)
	defer collection.Close()
	random := rand.New(rand.NewPCG(9, 10))

	result, output := sendPeer(t, collection, 40000, initiation(random, routerKeyA))
	assertNode(t, collection, 40000, result, output, 1)
	result, output = sendPeer(t, collection, 40001, transport(99))
	assertNode(t, collection, 40001, result, output, 1)
	result, _ = runProgram(t, collection, "mup_client_ingress", wireGuardFrame(routerPeer, routerAdvertised, 40002, 51821, transport(99)))
	if result != tcxNext {
		t.Fatalf("packet to a port without a listener: return value = %d, want TCX_NEXT", int32(result))
	}
}

// A listener of a local address comes before the listener of any address on
// the same port.
func TestListenerOfTheAddressComesFirst(t *testing.T) {
	collection := routerClientCollection(t, false)
	defer collection.Close()
	key, value, err := encodeListener(ListenerSettings{IP: routerAdvertised, Port: 51820, NodeMask: 0b01})
	if err != nil {
		t.Fatal(err)
	}
	putMapEntry(t, collection, "client_listeners", key, value)
	result, output := sendPeer(t, collection, 40000, transport(99))
	assertNode(t, collection, 40000, result, output, 0)
}

// The mac1 of the program equals router.Mac1 for random keys and messages: an
// initiation with the mac1 of the key matches, and one with a changed bit
// does not.
func TestRouterMac1MatchesTheGoMac1(t *testing.T) {
	collection := routerClientCollection(t, true)
	defer collection.Close()
	random := rand.New(rand.NewPCG(11, 12))
	key, value, err := encodeListener(ListenerSettings{Port: 51820, NodeMask: 0b01, Routed: true})
	if err != nil {
		t.Fatal(err)
	}
	putMapEntry(t, collection, "client_listeners", key, value)
	for round := range 64 {
		var mac1Key [32]byte
		for index := range mac1Key {
			mac1Key[index] = byte(random.Uint32())
		}
		putMapEntry(t, collection, "router_keys", uint32(0), encodeRouterKey(0, mac1Key))
		message := initiation(random, mac1Key)
		port := uint16(41000 + round)
		result, output := sendPeer(t, collection, port, message)
		assertNode(t, collection, port, result, output, 0)

		bit := random.IntN(132 * 8)
		message[bit/8] ^= 1 << (bit % 8)
		if bit/8 < 4 {
			// A changed type or reserved byte fails before the router.
			continue
		}
		assertDrop(t, collection, port+1000, message, protocol.DropRouterNoMatch)
	}
}
