package dataplane

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/protocol"
)

type ClientSettings struct {
	InstanceNonce uint64
	AdvertisedIP  netip.Addr
	Generation    uint32
	HealthyMask   uint32
	Groups        []GroupSettings
	Paths         []PathSettings
	// EgressPaths holds the egress path slots. A nil entry is an empty slot.
	EgressPaths []*EgressPathSettings
	// Listeners holds the listen addresses of the client and their nodes. A
	// full apply removes every other listener.
	Listeners []ListenerSettings
	// RouterKeys holds the router key slots, by slot index. Each slot has
	// the mac1 key of one WireGuard server and the node ID of that server. A
	// node can have several slots. A full apply clears every other slot.
	RouterKeys []RouterKeySettings
	// RouterBridges holds the router bridge of each node that sends its
	// peers straight to a WireGuard target, by node ID. Such a node has no
	// group. A full apply clears the bridge of every other node.
	RouterBridges map[uint8]RouterBridgeSettings
}

// MaxNodes is the number of client nodes, the groups of a client. A node ID
// is 0 to MaxNodes - 1. It must match MUP_MAX_NODES in bpf/include/mup_abi.h.
const MaxNodes = 8

// MaxRouterKeys is the number of router key slots of a client. It must match
// MUP_MAX_ROUTER_KEYS in bpf/include/mup_abi.h.
const MaxRouterKeys = 32

// RouterKeySettings is one router key slot: the mac1 key of a WireGuard
// server (see router.Mac1Key), and the node ID of the server. A handshake
// initiation whose mac1 matches the key goes to the node.
type RouterKeySettings struct {
	Node uint8
	Key  [32]byte
}

// GroupSettings configures the peers of one node. ID is the node ID, the
// index of the node in the config. PathMask holds one bit for each path slot
// of the group. DownMask holds one bit for each egress path slot of a group
// with separate egress paths, and EgressMode is the mode that the server uses
// for them.
type GroupSettings struct {
	ID         uint8
	Mode       config.Mode
	PathMask   uint8
	EgressMode config.Mode
	DownMask   uint8
}

// ListenerSettings configures one listen address of the client. An invalid
// IP or 0.0.0.0 is any local address. NodeMask holds one bit for each node ID
// on the listener. A listener without Routed has one node, and every peer
// packet goes to it. A routed listener finds the node of a peer from the mac1
// of its handshake initiation, with the router keys of its nodes.
type ListenerSettings struct {
	IP       netip.Addr
	Port     uint16
	NodeMask uint8
	Routed   bool
}

type PathSettings struct {
	DestinationIP netip.Addr
	SourceIP      netip.Addr
	Ifindex       int
	ServerPort    uint16
	Transport     protocol.TransportID
	Priority      uint8
	ReturnIP      netip.Addr
	ReturnPrefix  uint8
	Balance       config.Balance
	// ProxyBridge is set on an ingress reflect path that a bridge emits. The client
	// wraps the reflected packet for the bridge instead of sending it itself.
	ProxyBridge netip.Addr
	// SrcFirst and SrcLast are the source range of the path. Each data packet
	// takes a random UDP source port or ICMP identifier from it. Zero means
	// no range.
	SrcFirst uint16
	SrcLast  uint16
	// Limit is the bandwidth limit of the data that the client sends on the
	// path. Weight is the share of the path in the balancer mode, and zero
	// means the same share as a weight of one.
	Limit  RateLimit
	Weight uint8
}

// RateLimit is the bandwidth limit of a path. The zero value is no limit.
// With PerMember, each member of the pool of the path has its own limit of
// BitsPerSecond, and the path has no limit of its own.
type RateLimit struct {
	BitsPerSecond uint64
	PerMember     bool
}

type ServerSettings struct {
	Target      netip.AddrPort
	SourceIP    netip.Addr
	Ifindex     int
	ServerPorts config.PortRange
	// IngressIfindex turns on the ingress delivery of a target on this host,
	// and zero turns it off. IngressMAC is the Ethernet address of that
	// interface, which the injected packets carry as their destination.
	IngressIfindex int
	IngressMAC     net.HardwareAddr
}

func encodeClientSettings(settings ClientSettings) (
	mupClientConfigV1,
	map[uint32]mupPathGroupV1,
	[config.MaxPaths]mupPathConfigV1,
	mupPathStateV1,
	error,
) {
	var client mupClientConfigV1
	var paths [config.MaxPaths]mupPathConfigV1
	var state mupPathStateV1

	if settings.InstanceNonce == 0 {
		return client, nil, paths, state, errors.New("client instance nonce must be nonzero")
	}
	advertisedIP, err := requiredIPv4Word(settings.AdvertisedIP, "client advertised IP")
	if err != nil {
		return client, nil, paths, state, err
	}
	if len(settings.Paths) == 0 || len(settings.Paths) > config.MaxPaths {
		return client, nil, paths, state, fmt.Errorf("client requires between 1 and %d paths", config.MaxPaths)
	}
	configured := uint32(1)<<len(settings.Paths) - 1
	if settings.HealthyMask&^configured != 0 {
		return client, nil, paths, state, errors.New("healthy path mask references an unconfigured path")
	}
	if len(settings.Groups) == 0 {
		return client, nil, paths, state, errors.New("client requires at least one path group")
	}
	groups := make(map[uint32]mupPathGroupV1, len(settings.Groups))
	var assigned uint32
	var nodes uint8
	for _, group := range settings.Groups {
		encoded, err := encodeGroupSettings(group)
		if err != nil {
			return client, nil, paths, state, err
		}
		if _, exists := groups[uint32(group.ID)]; exists {
			return client, nil, paths, state, fmt.Errorf("duplicate path group for node %d", group.ID)
		}
		if assigned&uint32(group.PathMask) != 0 {
			return client, nil, paths, state, fmt.Errorf("path group of node %d shares a path with another group", group.ID)
		}
		assigned |= uint32(group.PathMask)
		nodes |= 1 << group.ID
		groups[uint32(group.ID)] = encoded
	}
	bridges, err := checkRouterBridges(settings.RouterBridges, nodes)
	if err != nil {
		return client, nil, paths, state, err
	}
	if err := checkListeners(settings.Listeners, nodes, bridges); err != nil {
		return client, nil, paths, state, err
	}
	if len(settings.RouterKeys) > MaxRouterKeys {
		return client, nil, paths, state, fmt.Errorf("client has %d router keys, and a client takes at most %d", len(settings.RouterKeys), MaxRouterKeys)
	}
	for slot, key := range settings.RouterKeys {
		if key.Node >= MaxNodes {
			return client, nil, paths, state, fmt.Errorf("router key %d names node %d, which is outside 0 to %d", slot, key.Node, MaxNodes-1)
		}
	}
	if assigned != configured {
		return client, nil, paths, state, errors.New("each path must belong to exactly one path group")
	}
	if len(settings.EgressPaths) > MaxEgressPaths {
		return client, nil, paths, state, fmt.Errorf("client accepts at most %d egress paths", MaxEgressPaths)
	}
	var egressConfigured, egressAssigned uint8
	for slot, egress := range settings.EgressPaths {
		if egress != nil {
			egressConfigured |= 1 << slot
		}
	}
	for _, group := range settings.Groups {
		if egressAssigned&group.DownMask != 0 {
			return client, nil, paths, state, fmt.Errorf("path group of node %d shares an egress path with another group", group.ID)
		}
		egressAssigned |= group.DownMask
	}
	if egressAssigned != egressConfigured {
		return client, nil, paths, state, errors.New("each egress path must belong to exactly one path group")
	}
	for index, path := range settings.Paths {
		if paths[index], err = encodePathSettings(index, path); err != nil {
			return client, nil, paths, state, err
		}
	}

	client = mupClientConfigV1{
		InstanceNonce: settings.InstanceNonce,
		AdvertisedIp:  advertisedIP,
		Generation:    settings.Generation,
	}
	state = mupPathStateV1{
		Generation:  settings.Generation,
		HealthyMask: settings.HealthyMask,
	}
	return client, groups, paths, state, nil
}

func encodeGroupSettings(group GroupSettings) (mupPathGroupV1, error) {
	if group.ID >= MaxNodes {
		return mupPathGroupV1{}, fmt.Errorf("path group node %d is outside 0 to %d", group.ID, MaxNodes-1)
	}
	if group.Mode > config.ModeRepeater {
		return mupPathGroupV1{}, fmt.Errorf("invalid mode %d for node %d", group.Mode, group.ID)
	}
	if group.PathMask == 0 {
		return mupPathGroupV1{}, fmt.Errorf("path group of node %d has no paths", group.ID)
	}
	if group.EgressMode > config.ModeRepeater {
		return mupPathGroupV1{}, fmt.Errorf("invalid egress mode %d for node %d", group.EgressMode, group.ID)
	}
	encoded := mupPathGroupV1{Mode: uint8(group.Mode), PathMask: group.PathMask, DownMask: group.DownMask}
	// An egress repeater sends copies on several egress paths, so the client
	// drops the later copies.
	if group.DownMask != 0 && group.EgressMode == config.ModeRepeater {
		encoded.Flags = groupFlagDedup
	}
	return encoded, nil
}

// groupFlagDedup mirrors MUP_GROUP_FLAG_DEDUP in bpf/include/mup_abi.h.
const groupFlagDedup uint8 = 1 << 0

// encodePathReturn encodes the return IP or return pool of a path slot. A path
// without a return IP has an empty entry.
func encodePathReturn(index int, path PathSettings) (mupPathReturnV1, error) {
	if path.ReturnPrefix != 0 {
		base, err := requiredIPv4Word(path.ReturnIP, fmt.Sprintf("path %d return pool base", index))
		if err != nil {
			return mupPathReturnV1{}, err
		}
		flags := protocol.ControlFlagReturnPool
		if path.Balance == config.BalancePerPacket {
			flags |= protocol.ControlFlagBalancePerPacket
		}
		return mupPathReturnV1{ReturnIp: base, Flags: flags, Prefix: path.ReturnPrefix}, nil
	}
	if !path.ReturnIP.IsValid() {
		return mupPathReturnV1{}, nil
	}
	returnIP, err := requiredIPv4Word(path.ReturnIP, fmt.Sprintf("path %d return IP", index))
	if err != nil {
		return mupPathReturnV1{}, err
	}
	return mupPathReturnV1{ReturnIp: returnIP, Flags: protocol.ControlFlagReturnIP}, nil
}

// encodeIngressReflect encodes the reflect members of an ingress reflect path slot. The
// client reflects the ingress through these members. An empty list is an empty
// entry, so the client egress leaves the slot as a direct path. perPacket picks
// the per-packet balance mode, and false picks the per-peer mode.
func encodeIngressReflect(members []netip.Addr, perPacket bool) (mupUpReflectV1, error) {
	var reflect mupUpReflectV1
	if len(members) > len(reflect.Members) {
		return reflect, fmt.Errorf("ingress reflect path has %d members, at most %d", len(members), len(reflect.Members))
	}
	for position, member := range members {
		word, err := requiredIPv4Word(member, fmt.Sprintf("ingress reflect member %d", position))
		if err != nil {
			return reflect, err
		}
		reflect.Members[position] = word
	}
	reflect.Count = uint32(len(members))
	if perPacket {
		reflect.Flags = protocol.ControlFlagBalancePerPacket
	}
	return reflect, nil
}

func encodePathSettings(index int, path PathSettings) (mupPathConfigV1, error) {
	if index < 0 || index >= config.MaxPaths {
		return mupPathConfigV1{}, fmt.Errorf("path slot %d is outside 0 to %d", index, config.MaxPaths-1)
	}
	destinationIP, err := requiredIPv4Word(path.DestinationIP, fmt.Sprintf("path %d destination IP", index))
	if err != nil {
		return mupPathConfigV1{}, err
	}
	sourceIP, err := requiredIPv4Word(path.SourceIP, fmt.Sprintf("path %d source IP", index))
	if err != nil {
		return mupPathConfigV1{}, err
	}
	if path.Ifindex <= 0 {
		return mupPathConfigV1{}, fmt.Errorf("path %d interface index must be positive", index)
	}
	if path.ServerPort == 0 {
		return mupPathConfigV1{}, fmt.Errorf("path %d server port must be nonzero", index)
	}
	if path.Transport > protocol.TransportICMP {
		return mupPathConfigV1{}, fmt.Errorf("path %d has invalid transport %d", index, path.Transport)
	}
	var bridge uint32
	if path.ProxyBridge.IsValid() {
		if bridge, err = requiredIPv4Word(path.ProxyBridge, fmt.Sprintf("path %d bridge", index)); err != nil {
			return mupPathConfigV1{}, err
		}
	}
	encoded := mupPathConfigV1{
		DestinationIp: destinationIP,
		SourceIp:      sourceIP,
		Ifindex:       uint32(path.Ifindex),
		ServerPort:    path.ServerPort,
		Transport:     uint8(path.Transport),
		Priority:      path.Priority,
		Bridge:        bridge,
	}
	setPathLimitFields(&encoded, path)
	return encoded, nil
}

// encodePathSrc encodes the source range of a client path or egress path.
// Zero for both encodes no range.
func encodePathSrc(name string, first, last uint16) (mupPathSrcV1, error) {
	if first == 0 && last == 0 {
		return mupPathSrcV1{}, nil
	}
	if first == 0 || last < first {
		return mupPathSrcV1{}, fmt.Errorf("%s source range %d-%d must have FIRST from 1 and not above LAST", name, first, last)
	}
	return mupPathSrcV1{First: first, Last: last}, nil
}

func encodeServerSettings(settings ServerSettings) (mupServerConfigV1, mupServerPortsV1, error) {
	var server mupServerConfigV1
	var ports mupServerPortsV1

	if !settings.Target.IsValid() || settings.Target.Port() == 0 {
		return server, ports, errors.New("server target must be a nonzero IPv4:PORT")
	}
	targetIP, err := requiredIPv4Word(settings.Target.Addr(), "server target IP")
	if err != nil {
		return server, ports, err
	}
	sourceIP, err := requiredIPv4Word(settings.SourceIP, "server target-facing source IP")
	if err != nil {
		return server, ports, err
	}
	if settings.Ifindex <= 0 {
		return server, ports, errors.New("server target-facing interface index must be positive")
	}
	if settings.ServerPorts.First == 0 || settings.ServerPorts.Last < settings.ServerPorts.First {
		return server, ports, errors.New("server ports must be a nonzero range")
	}
	return mupServerConfigV1{
		TargetIp:   targetIP,
		SourceIp:   sourceIP,
		Ifindex:    uint32(settings.Ifindex),
		TargetPort: settings.Target.Port(),
		ServerPort: settings.ServerPorts.First,
	}, mupServerPortsV1{First: settings.ServerPorts.First, Last: settings.ServerPorts.Last}, nil
}

// encodeTargetIngress encodes the ingress delivery of a target. A zero
// interface index encodes the off state.
func encodeTargetIngress(settings ServerSettings) (mupTargetIngressV1, error) {
	var ingress mupTargetIngressV1
	if settings.IngressIfindex == 0 {
		return ingress, nil
	}
	if settings.IngressIfindex < 0 {
		return ingress, errors.New("target ingress interface index must be positive")
	}
	if len(settings.IngressMAC) != 6 {
		return ingress, errors.New("target ingress interface needs a 6-byte Ethernet address")
	}
	if settings.Target.Addr() != settings.SourceIP {
		return ingress, errors.New("target ingress needs a target address on this host")
	}
	ingress.Ifindex = uint32(settings.IngressIfindex)
	copy(ingress.Mac[:], settings.IngressMAC)
	return ingress, nil
}

func requiredIPv4Word(address netip.Addr, name string) (uint32, error) {
	if !address.Is4() || address.IsUnspecified() {
		return 0, fmt.Errorf("%s must be a nonzero IPv4 address", name)
	}
	bytes := address.As4()
	return binary.NativeEndian.Uint32(bytes[:]), nil
}

// ipv4FromWord reverses requiredIPv4Word. The word holds the address bytes in
// network order.
func ipv4FromWord(word uint32) netip.Addr {
	var bytes [4]byte
	binary.NativeEndian.PutUint32(bytes[:], word)
	return netip.AddrFrom4(bytes)
}
