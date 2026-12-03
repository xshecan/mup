package dataplane

import (
	"errors"
	"fmt"
	"math/bits"
	"net/netip"

	"github.com/cilium/ebpf"

	"github.com/xshecan/mup/router"
)

// listenerKey encodes a listen address. An invalid IP or 0.0.0.0 is any
// local address, which the program keeps as 0.
func listenerKey(ip netip.Addr, port uint16) (mupClientListenerKeyV1, error) {
	if port == 0 {
		return mupClientListenerKeyV1{}, errors.New("listener port must be nonzero")
	}
	key := mupClientListenerKeyV1{Port: port}
	if !ip.IsValid() || (ip.Is4() && ip.IsUnspecified()) {
		return key, nil
	}
	word, err := requiredIPv4Word(ip, "listener IP")
	if err != nil {
		return key, err
	}
	key.LocalIp = word
	return key, nil
}

// encodeListener encodes one listener. A listener without routing has
// exactly one node, because the program sends each of its peers to that node.
func encodeListener(listener ListenerSettings) (mupClientListenerKeyV1, mupClientListenerV1, error) {
	key, err := listenerKey(listener.IP, listener.Port)
	if err != nil {
		return key, mupClientListenerV1{}, err
	}
	if listener.NodeMask == 0 {
		return key, mupClientListenerV1{}, fmt.Errorf("listener %s has no node", listenerName(listener.IP, listener.Port))
	}
	value := mupClientListenerV1{NodeMask: listener.NodeMask}
	if listener.Routed {
		value.Routed = 1
	} else if bits.OnesCount8(listener.NodeMask) != 1 {
		return key, value, fmt.Errorf("listener %s has %d nodes, and a listener without routing has one", listenerName(listener.IP, listener.Port), bits.OnesCount8(listener.NodeMask))
	}
	return key, value, nil
}

// checkListeners checks the listeners of a full apply: each encodes, no two
// share an address, and each node of a listener has a group in groups or a
// router bridge in bridges. The program sends a peer to a router bridge only
// on a routed listener.
func checkListeners(listeners []ListenerSettings, groups, bridges uint8) error {
	seen := make(map[mupClientListenerKeyV1]bool, len(listeners))
	for _, listener := range listeners {
		key, value, err := encodeListener(listener)
		if err != nil {
			return err
		}
		if seen[key] {
			return fmt.Errorf("duplicate listener %s", listenerName(listener.IP, listener.Port))
		}
		seen[key] = true
		if missing := value.NodeMask &^ (groups | bridges); missing != 0 {
			return fmt.Errorf("listener %s names node %d, which has no path group and no router bridge", listenerName(listener.IP, listener.Port), bits.TrailingZeros8(missing))
		}
		if bridged := value.NodeMask & bridges; bridged != 0 && !listener.Routed {
			return fmt.Errorf("listener %s names the router bridge of node %d, but only a routed listener sends peers to a router bridge", listenerName(listener.IP, listener.Port), bits.TrailingZeros8(bridged))
		}
	}
	return nil
}

// listenerName writes a listen address as the config does: the port alone
// for any local address.
func listenerName(ip netip.Addr, port uint16) string {
	if !ip.IsValid() || ip.IsUnspecified() {
		return fmt.Sprint(port)
	}
	return netip.AddrPortFrom(ip, port).String()
}

// encodeRouterKey encodes a router key slot from the mac1 key of a WireGuard
// server and the node ID of the server. The slot holds the BLAKE2s state
// after the key block, so the program compresses only the blocks of the
// initiation.
func encodeRouterKey(node uint8, key [32]byte) mupRouterKeyV1 {
	return mupRouterKeyV1{H: router.Mac1State(key), Valid: 1, Node: uint32(node)}
}

// checkRouterKeySlot checks the index of a router key slot.
func checkRouterKeySlot(slot uint8) error {
	if slot >= MaxRouterKeys {
		return fmt.Errorf("router key %d is outside 0 to %d", slot, MaxRouterKeys-1)
	}
	return nil
}

func checkNode(node uint8) error {
	if node >= MaxNodes {
		return fmt.Errorf("node %d is outside 0 to %d", node, MaxNodes-1)
	}
	return nil
}

// RouterBridgePortBase is the base of the source ports of a router bridge: the
// peer with token T uses the port RouterBridgePortBase + T toward the target.
// It must match MUP_ROUTER_BRIDGE_PORT_BASE in bpf/include/mup_abi.h.
const RouterBridgePortBase = 61440

// RouterBridgeSettings configures the router bridge of one node, which sends
// the peers of the node straight to a WireGuard target. Source is the source
// address toward the target, and Ifindex the interface of the route to it.
type RouterBridgeSettings struct {
	Target  netip.AddrPort
	Source  netip.Addr
	Ifindex int
}

// RouterBridgeName is the display name of a router bridge.
func RouterBridgeName(target netip.AddrPort) string {
	return "bridge " + target.String()
}

// routerBridgeKey encodes the target of a router bridge.
func routerBridgeKey(target netip.AddrPort) (mupRouterBridgeKeyV1, error) {
	word, err := requiredIPv4Word(target.Addr(), "router bridge target")
	if err != nil {
		return mupRouterBridgeKeyV1{}, err
	}
	if target.Port() == 0 {
		return mupRouterBridgeKeyV1{}, fmt.Errorf("router bridge target %s needs a nonzero port", target)
	}
	return mupRouterBridgeKeyV1{Ip: word, Port: target.Port()}, nil
}

// encodeRouterBridge encodes a router bridge and the key of its target.
func encodeRouterBridge(bridge RouterBridgeSettings) (mupRouterBridgeKeyV1, mupRouterBridgeV1, error) {
	key, err := routerBridgeKey(bridge.Target)
	if err != nil {
		return key, mupRouterBridgeV1{}, err
	}
	source, err := requiredIPv4Word(bridge.Source, "router bridge source")
	if err != nil {
		return key, mupRouterBridgeV1{}, err
	}
	if bridge.Ifindex <= 0 {
		return key, mupRouterBridgeV1{}, fmt.Errorf("router bridge %s has the invalid interface index %d", bridge.Target, bridge.Ifindex)
	}
	return key, mupRouterBridgeV1{
		TargetIp: key.Ip, SourceIp: source, TargetPort: key.Port,
		Ifindex: uint32(bridge.Ifindex), Valid: 1,
	}, nil
}

// targetKey returns the key of the target of an encoded router bridge.
func (b mupRouterBridgeV1) targetKey() mupRouterBridgeKeyV1 {
	return mupRouterBridgeKeyV1{Ip: b.TargetIp, Port: b.TargetPort}
}

// checkRouterBridges checks the router bridges of a full apply and returns
// their nodes as a mask. Each node is in range and has no group in groups,
// each bridge encodes, and no two bridges share a target.
func checkRouterBridges(bridges map[uint8]RouterBridgeSettings, groups uint8) (uint8, error) {
	var nodes uint8
	targets := make(map[mupRouterBridgeKeyV1]uint8, len(bridges))
	for node, bridge := range bridges {
		if err := checkNode(node); err != nil {
			return 0, fmt.Errorf("router bridge: %w", err)
		}
		if groups&(1<<node) != 0 {
			return 0, fmt.Errorf("node %d has a path group and a router bridge, and a node has one of them", node)
		}
		key, _, err := encodeRouterBridge(bridge)
		if err != nil {
			return 0, err
		}
		if other, exists := targets[key]; exists {
			return 0, fmt.Errorf("the router bridges of the nodes %d and %d have the same target %s", min(node, other), max(node, other), bridge.Target)
		}
		targets[key] = node
		nodes |= 1 << node
	}
	return nodes, nil
}

// routerBridgeMap is a BPF map that the runtime reads, writes, and deletes
// from. *ebpf.Map implements it.
type routerBridgeMap interface {
	Lookup(key, valueOut interface{}) error
	Update(key, value interface{}, flags ebpf.MapUpdateFlags) error
	Delete(key interface{}) error
}

// setRouterBridge writes the router bridge of a node, and its target in
// targets. The old target of the node leaves targets. A target that the
// bridge of another node has is an error.
func setRouterBridge(bridges, targets routerBridgeMap, node uint8, bridge RouterBridgeSettings) error {
	if err := checkNode(node); err != nil {
		return err
	}
	key, value, err := encodeRouterBridge(bridge)
	if err != nil {
		return err
	}
	var owner uint32
	if err := targets.Lookup(key, &owner); err == nil && owner != uint32(node) {
		var other mupRouterBridgeV1
		if err := bridges.Lookup(owner, &other); err == nil && other.Valid != 0 && other.targetKey() == key {
			return fmt.Errorf("the router bridge of node %d already has the target %s", owner, bridge.Target)
		}
	} else if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("look up router bridge target %s: %w", bridge.Target, err)
	}
	var old mupRouterBridgeV1
	if err := bridges.Lookup(uint32(node), &old); err != nil {
		return fmt.Errorf("look up router bridge of node %d: %w", node, err)
	}
	if old.Valid != 0 && old.targetKey() != key {
		if err := deleteBridgeTarget(targets, old.targetKey(), node); err != nil {
			return err
		}
	}
	if err := targets.Update(key, uint32(node), ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update router bridge target %s: %w", bridge.Target, err)
	}
	if err := bridges.Update(uint32(node), value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update router bridge of node %d: %w", node, err)
	}
	return nil
}

// clearRouterBridge removes the router bridge of a node and its target.
func clearRouterBridge(bridges, targets routerBridgeMap, node uint8) error {
	if err := checkNode(node); err != nil {
		return err
	}
	var old mupRouterBridgeV1
	if err := bridges.Lookup(uint32(node), &old); err != nil {
		return fmt.Errorf("look up router bridge of node %d: %w", node, err)
	}
	if err := bridges.Update(uint32(node), mupRouterBridgeV1{}, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("clear router bridge of node %d: %w", node, err)
	}
	if old.Valid != 0 {
		return deleteBridgeTarget(targets, old.targetKey(), node)
	}
	return nil
}

// deleteBridgeTarget removes a target from targets if it names node.
func deleteBridgeTarget(targets routerBridgeMap, key mupRouterBridgeKeyV1, node uint8) error {
	var owner uint32
	err := targets.Lookup(key, &owner)
	if errors.Is(err, ebpf.ErrKeyNotExist) || (err == nil && owner != uint32(node)) {
		return nil
	}
	if err == nil {
		err = targets.Delete(key)
	}
	if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("delete router bridge target of node %d: %w", node, err)
	}
	return nil
}
