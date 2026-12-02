//go:build linux

package dataplane

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/xshecan/mup/protocol"
)

// flowletPause is longer than MUP_FLOWLET_GAP_NS of 10 ms, so the next packet
// of a peer after it starts a new flowlet.
const flowletPause = 15 * time.Millisecond

// flowletFuture is a last packet time far ahead of the monotonic clock. A
// record with it sees no pause at the next packet, however slow the test runs.
const flowletFuture = uint64(1) << 62

var flowletMembers = []netip.Addr{
	netip.MustParseAddr("198.51.100.40"),
	netip.MustParseAddr("198.51.100.41"),
	netip.MustParseAddr("198.51.100.42"),
	netip.MustParseAddr("198.51.100.43"),
}

// flowletOffset is the offset that puts the flowlet start of token on member
// among count members. The start is the 32-bit sum of the per-peer hash and
// the offset, modulo count, as in the BPF program.
func flowletOffset(t *testing.T, token, member, count uint32) uint32 {
	t.Helper()
	hash := token * 0x9e3779b1
	hash ^= hash >> 16
	for offset := range 2 * count {
		if (hash+offset)%count == member {
			return offset
		}
	}
	t.Fatalf("no offset puts token %d on member %d of %d", token, member, count)
	return 0
}

// setEgressFlowlet writes the flowlet of peer token on the pool of egress path
// pathID of the test client, so its next reply takes member among count
// members.
func setEgressFlowlet(t *testing.T, collection *ebpf.Collection, pathID, token, member, count uint32) {
	t.Helper()
	key := mupReflectorFlowletKeyV1{
		Client:    mupClientKeyV1{AdvertisedIp: mustTestWord(t, ingressClient), InstanceNonce: 7},
		PeerToken: uint16(token),
		PathId:    uint8(pathID),
	}
	putMapEntry(t, collection, "reflector_flowlets", key, mupFlowletV1{LastNs: flowletFuture, Offset: flowletOffset(t, token, member, count)})
}

// flowletCloseLimit bounds the time from the start of one send to the end of
// the next. Below it, the program cannot have seen a pause of
// MUP_FLOWLET_GAP_NS between the two packets.
const flowletCloseLimit = 9 * time.Millisecond

// errFlowletSlow marks a round whose sends came too far apart to prove that a
// peer stays on its member. A busy host can stall the test that long.
var errFlowletSlow = errors.New("two sends came too far apart")

// sendClose sends count packets with send, close together, and checks that
// each went to want. It returns errFlowletSlow when two sends came far enough
// apart that the program could have seen a pause.
func sendClose(t *testing.T, count int, want netip.Addr, send func() netip.Addr) error {
	t.Helper()
	var previous time.Time
	var got []netip.Addr
	for range count {
		start := time.Now()
		got = append(got, send())
		if !previous.IsZero() && time.Since(previous) >= flowletCloseLimit {
			return errFlowletSlow
		}
		previous = start
	}
	for packet, member := range got {
		if member != want {
			t.Fatalf("packet %d of %v went to %s, want %s", packet, got, member, want)
		}
	}
	return nil
}

// retryFlowlet runs attempt until it ends without errFlowletSlow. Each
// attempt loads its own collection, so it starts without flowlets.
func retryFlowlet(t *testing.T, attempt func() error) {
	t.Helper()
	for range 5 {
		err := attempt()
		if err == nil {
			return
		}
		if !errors.Is(err, errFlowletSlow) {
			t.Fatal(err)
		}
		t.Log("the host stalled the test, trying again")
	}
	t.Fatal("the host stalled every attempt, so the flowlets stay unproven")
}

// ingressReflectDestination sends a packet of the peer at source port port
// through the ingress reflect pool and returns the member it went to.
func ingressReflectDestination(t *testing.T, collection *ebpf.Collection, port uint16) netip.Addr {
	t.Helper()
	frame := udpWireGuardFrame(t, ingressPeer, ingressAdvertised, port, 51820, 0)
	result, output := runProgram(t, collection, "mup_client_ingress", frame)
	if result != tcActRedirect {
		t.Fatalf("return value = %d, want the redirect", int32(result))
	}
	assertIngressReflectICMP(t, output, flowletMembers...)
	return netip.AddrFrom4([4]byte(output[14+16 : 14+20]))
}

// assertIngressFlowlets sends packets of the peer of port 40000 in rounds with
// a pause between them, and checks that each round stays on one member, from
// the per-peer member on.
func assertIngressFlowlets(t *testing.T, collection *ebpf.Collection, rounds uint32) error {
	t.Helper()
	start := memberStart(5, 4)
	for pause := range rounds {
		want := flowletMembers[(start+pause)%4]
		err := sendClose(t, 4, want, func() netip.Addr { return ingressReflectDestination(t, collection, 40000) })
		if err != nil {
			return err
		}
		time.Sleep(flowletPause)
	}
	return nil
}

// The packets of a peer that come close together stay on one member of a
// per-packet ingress reflect pool, the member of the per-peer hash.
func TestClientKeepsAFlowletOnOneMember(t *testing.T) {
	retryFlowlet(t, func() error {
		collection := ingressReflectClientCollection(t, protocol.TransportICMP, flowletMembers, true)
		defer collection.Close()
		return sendClose(t, 8, flowletMembers[memberStart(5, 4)], func() netip.Addr {
			return ingressReflectDestination(t, collection, 40000)
		})
	})
}

// A pause longer than the flowlet gap moves the peer to the next member, and
// the packets after it stay there.
func TestClientMovesAPeerToTheNextMemberAfterAPause(t *testing.T) {
	retryFlowlet(t, func() error {
		collection := ingressReflectClientCollection(t, protocol.TransportICMP, flowletMembers, true)
		defer collection.Close()
		return assertIngressFlowlets(t, collection, 3)
	})
}

// Two peers of one per-packet pool start on the members of their per-peer
// hash, each with a flowlet of its own.
func TestClientStartsTwoPeersAtTheirPerPeerMembers(t *testing.T) {
	if memberStart(5, 4) == memberStart(6, 4) {
		t.Fatal("tokens 5 and 6 hash to one member, so the test proves nothing")
	}
	retryFlowlet(t, func() error {
		collection := ingressReflectClientCollection(t, protocol.TransportICMP, flowletMembers, true)
		defer collection.Close()
		// Token 5 is free already. The peer of port 40001 takes token 6.
		if err := collection.Maps["free_peer_tokens"].Update(nil, uint32(6), ebpf.UpdateAny); err != nil {
			t.Fatalf("push a peer token: %v", err)
		}
		// The peers take turns, so each packet of one peer comes close
		// to its last one.
		peers := []struct {
			port  uint16
			token uint32
		}{{40000, 5}, {40001, 6}, {40000, 5}, {40001, 6}}
		var previous time.Time
		var got []netip.Addr
		for _, peer := range peers {
			start := time.Now()
			got = append(got, ingressReflectDestination(t, collection, peer.port))
			if !previous.IsZero() && time.Since(previous) >= flowletCloseLimit {
				return errFlowletSlow
			}
			previous = start
		}
		for index, peer := range peers {
			if want := flowletMembers[memberStart(peer.token, 4)]; got[index] != want {
				t.Fatalf("packet %d of token %d went to %s, want its per-peer member %s", index, peer.token, got[index], want)
			}
		}
		return nil
	})
}

// With a bandwidth limit per member, the room check starts at the member of
// the flowlet, so a peer stays on it until a pause moves it to the next one.
func TestClientRoomCheckFollowsTheFlowlet(t *testing.T) {
	retryFlowlet(t, func() error {
		collection := ingressReflectClientCollection(t, protocol.TransportICMP, flowletMembers, true)
		defer collection.Close()
		limitClientPath(t, collection, 0, limitFlagMember, 1, limitHugeRate)
		return assertIngressFlowlets(t, collection, 2)
	})
}

// perPacketEgressCollection is egressReplyCollection in failover mode with
// only path 1 healthy, whose pool of two members has the per-packet mode.
func perPacketEgressCollection(t *testing.T) *ebpf.Collection {
	t.Helper()
	collection := egressReplyCollection(t, 0, 0b10)
	client := mupClientKeyV1{AdvertisedIp: mustTestWord(t, ingressClient), InstanceNonce: 7}
	key := mupDownPathKeyV1{Client: client, PathId: 1}
	var path mupDownPathV1
	if err := collection.Maps["server_down_paths"].Lookup(key, &path); err != nil {
		t.Fatalf("read egress path 1: %v", err)
	}
	path.Flags |= protocol.ControlFlagBalancePerPacket
	putMapEntry(t, collection, "server_down_paths", key, path)
	return collection
}

// egressReplyMember sends a reply of token 9 and returns the pool member that
// it went to.
func egressReplyMember(t *testing.T, collection *ebpf.Collection) netip.Addr {
	t.Helper()
	result, output := targetReply(t, collection)
	assertReplyLeaves(t, result)
	assertReflectedICMP(t, output)
	return netip.AddrFrom4([4]byte(output[14+16 : 14+20]))
}

// assertEgressFlowlets sends replies in rounds with a pause between them, and
// checks that each round stays on one member, from the per-peer member on.
func assertEgressFlowlets(t *testing.T, collection *ebpf.Collection, rounds uint32) error {
	t.Helper()
	members := []netip.Addr{egressMemberA, egressMemberB}
	start := memberStart(9, 2)
	for pause := range rounds {
		err := sendClose(t, 4, members[(start+pause)%2], func() netip.Addr { return egressReplyMember(t, collection) })
		if err != nil {
			return err
		}
		time.Sleep(flowletPause)
	}
	return nil
}

// The replies of a peer on a per-packet egress pool stay on the member of
// their flowlet, and a pause moves the peer to the next member.
func TestServerKeepsAFlowletOnOneEgressMember(t *testing.T) {
	retryFlowlet(t, func() error {
		collection := perPacketEgressCollection(t)
		defer collection.Close()
		return assertEgressFlowlets(t, collection, 3)
	})
}

// With a bandwidth limit per member, the room check of the server starts at
// the member of the flowlet, with the key of the member choice.
func TestServerRoomCheckFollowsTheFlowlet(t *testing.T) {
	retryFlowlet(t, func() error {
		collection := perPacketEgressCollection(t)
		defer collection.Close()
		limitEgressPath(t, collection, 1, limitFlagMember, limitHugeRate)
		return assertEgressFlowlets(t, collection, 2)
	})
}

// routePoolCollection loads a server with a route of token 9 whose replies
// return through a per-packet UDP pool of the four flowletMembers, with the
// healthy members of healthy. The route has no egress group.
func routePoolCollection(t *testing.T, healthy uint64) *ebpf.Collection {
	t.Helper()
	collection, client := targetIngressCollection(t)
	base := mustTestWord(t, flowletMembers[0])
	routeKey := mupServerRouteKeyV1{Client: client, PeerToken: 9}
	routeValue := mupServerRouteValueV1{
		TargetPort: 20000, ServerPort: 5000, Transport: uint8(protocol.TransportUDP),
		Flags:          protocol.ControlFlagReturnPool | protocol.ControlFlagBalancePerPacket,
		ClientSourceIp: client.AdvertisedIp, ServerLocalIp: mustTestWord(t, ingressTarget), ReturnIp: base,
		Ifindex: 1, ListenPort: 51821,
	}
	putMapEntry(t, collection, "server_route_by_key", routeKey, routeValue)
	putMapEntry(t, collection, "server_route_by_port", uint16(20000), mupServerReverseValueV1{RouteKey: routeKey, RouteValue: routeValue})
	setRoutePoolHealth(t, collection, healthy)
	return collection
}

func setRoutePoolHealth(t *testing.T, collection *ebpf.Collection, healthy uint64) {
	t.Helper()
	pool := mupReflectorPoolV1{Count: uint32(len(flowletMembers)), HealthyMask: healthy}
	for index, member := range flowletMembers {
		pool.Addresses[index] = mustTestWord(t, member)
	}
	key := mupReflectorKeyV1{Base: mustTestWord(t, flowletMembers[0]), Transport: uint8(protocol.TransportUDP)}
	putMapEntry(t, collection, "reflector_pools", key, pool)
}

func routePoolMember(t *testing.T, collection *ebpf.Collection) netip.Addr {
	t.Helper()
	result, output := targetReply(t, collection)
	assertReplyLeaves(t, result)
	source := netip.AddrFrom4([4]byte(output[14+12 : 14+16]))
	assertUDPHeader(t, output, source, ingressClient, 5000, 51821)
	return source
}

// The return pool of a route keeps the replies of a peer on the member of its
// flowlet. A pause moves the peer to the next member, and the walk skips a
// member that is not healthy.
func TestServerRoutePoolSkipsAnUnhealthyMemberAfterAPause(t *testing.T) {
	start := memberStart(9, 4)
	retryFlowlet(t, func() error {
		collection := routePoolCollection(t, 0b1111)
		defer collection.Close()
		send := func() netip.Addr { return routePoolMember(t, collection) }
		if err := sendClose(t, 4, flowletMembers[start], send); err != nil {
			return err
		}
		// The next member is not healthy, so the peer moves past it.
		setRoutePoolHealth(t, collection, 0b1111&^(1<<((start+1)%4)))
		time.Sleep(flowletPause)
		return sendClose(t, 4, flowletMembers[(start+2)%4], send)
	})
}
