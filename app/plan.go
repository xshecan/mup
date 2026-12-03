package app

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/dataplane"
)

const defaultPinRoot = "/sys/fs/bpf/mup"

type routeResolver interface {
	Resolve(destination netip.Addr, interfaceName string) (source netip.Addr, ifindex int, err error)
	UpInterfaceIndexes() ([]int, error)
	LoopbackIndex() (int, error)
	HardwareAddr(ifindex int) (net.HardwareAddr, error)
}

type runtimePlan struct {
	pinRoot         string
	attachIfindexes []int
	client          *dataplane.ClientSettings
	server          *dataplane.ServerSettings
}

func buildPlan(appConfig config.App, nonce uint64, resolver routeResolver) (runtimePlan, error) {
	roles := 0
	for _, set := range []bool{appConfig.Client != nil, appConfig.Server != nil, len(appConfig.BridgeEntries()) > 0} {
		if set {
			roles++
		}
	}
	if roles != 1 {
		return runtimePlan{}, errors.New("exactly one client, server, or bridge configuration is required")
	}
	attachIfindexes, err := resolver.UpInterfaceIndexes()
	if err != nil {
		return runtimePlan{}, fmt.Errorf("enumerate interfaces: %w", err)
	}
	// A bridge takes packets on every interface, and the start writes its
	// settings with the addresses of that moment.
	if len(appConfig.BridgeEntries()) > 0 {
		return runtimePlan{
			pinRoot:         defaultPinRoot + "/bridge",
			attachIfindexes: uniqueSortedPositive(attachIfindexes),
		}, nil
	}

	if appConfig.Client != nil {
		client := appConfig.Client
		settings := dataplane.ClientSettings{
			InstanceNonce: nonce,
			AdvertisedIP:  client.AdvertisedIP,
			Generation:    1,
			Groups:        make([]dataplane.GroupSettings, 0, len(client.Groups)),
			Paths:         make([]dataplane.PathSettings, 0, config.MaxPaths),
		}
		var ingressReflectMask uint32
		for index, group := range client.Groups {
			var pathMask uint8
			first := len(settings.Paths)
			for _, path := range group.Paths {
				slot := len(settings.Paths)
				// An ingress reflect path sends to the via host, so the interface
				// comes from the route to the via, not to the server. The path
				// starts unhealthy, because the control plane finds the healthy
				// members before it carries the ingress.
				destination := path.Server
				if path.IngressReflect(group.Split()) {
					destination = path.ReturnIP
					ingressReflectMask |= 1 << slot
				}
				if path.BridgeReflect() {
					// A bridge reflect route sends the wrapped packet to the
					// bridge, so the interface comes from the route to the
					// bridge, not to the via members.
					destination = path.ProxyBridge
				}
				_, ifindex, err := resolver.Resolve(destination, path.Interface)
				if err != nil {
					return runtimePlan{}, fmt.Errorf("resolve client path %d: %w", slot, err)
				}
				if ifindex <= 0 {
					return runtimePlan{}, fmt.Errorf("resolve client path %d: invalid interface index %d", slot, ifindex)
				}
				attachIfindexes = append(attachIfindexes, ifindex)
				settings.Paths = append(settings.Paths, clientPathSettings(path, client.AdvertisedIP, ifindex, uint8(slot)))
				pathMask |= 1 << slot
			}
			weights := balancerWeights(group.Mode, groupRateShares(group.Paths, first))
			for slot := first; slot < len(settings.Paths); slot++ {
				settings.Paths[slot].Weight = weights[slot]
			}
			var egressMask uint8
			for _, egress := range group.EgressPaths {
				egressSettings := dataplane.EgressPathFromConfig(egress)
				egressMask |= 1 << len(settings.EgressPaths)
				settings.EgressPaths = append(settings.EgressPaths, &egressSettings)
			}
			settings.Groups = append(settings.Groups, dataplane.GroupSettings{
				ID:         uint8(index),
				Mode:       group.Mode,
				PathMask:   pathMask,
				EgressMode: group.EgressMode,
				DownMask:   egressMask,
			})
		}
		for _, listener := range client.Listeners(appConfig.Router) {
			settings.Listeners = append(settings.Listeners, dataplane.ListenerSettings{
				IP: listener.Listen.IP, Port: listener.Listen.Port, NodeMask: listener.NodeMask(), Routed: listener.Routed,
			})
		}
		// Each router entry takes one router key slot, in the order of the
		// entries. A server or a router bridge with several entries has
		// several slots with its node ID.
		for _, slot := range client.RouterSlots(appConfig.Router) {
			settings.RouterKeys = append(settings.RouterKeys, dataplane.RouterKeySettings{Node: uint8(slot.Node), Key: slot.Key})
		}
		// A router bridge takes the node ID after the servers. It has no
		// registration, paths or health: the client sends its peers straight
		// to its target.
		for _, bridge := range client.RouterBridges(appConfig.Router) {
			resolved, err := resolveRouterBridge(bridge.Target, resolver)
			if err != nil {
				return runtimePlan{}, err
			}
			if settings.RouterBridges == nil {
				settings.RouterBridges = make(map[uint8]dataplane.RouterBridgeSettings)
			}
			settings.RouterBridges[uint8(bridge.Node)] = resolved
			attachIfindexes = append(attachIfindexes, resolved.Ifindex)
		}
		settings.HealthyMask = (uint32(1)<<len(settings.Paths) - 1) &^ ingressReflectMask
		return runtimePlan{
			pinRoot:         defaultPinRoot + "/client",
			attachIfindexes: uniqueSortedPositive(attachIfindexes),
			client:          &settings,
		}, nil
	}

	server := appConfig.Server
	sourceIP, ifindex, err := resolver.Resolve(server.Target.Addr(), "")
	if err != nil {
		return runtimePlan{}, fmt.Errorf("resolve server target route: %w", err)
	}
	if ifindex <= 0 {
		return runtimePlan{}, fmt.Errorf("resolve server target route: invalid interface index %d", ifindex)
	}
	var ingressMAC net.HardwareAddr
	ingressIfindex := 0
	if server.TargetIngress {
		// The target must be an address of this host, so that the packets
		// injected into the ingress hook of its interface reach it.
		if sourceIP != server.Target.Addr() {
			return runtimePlan{}, fmt.Errorf("server target_ingress needs a target address on this host, but %s routes from %s", server.Target.Addr(), sourceIP)
		}
		ingressMAC, err = resolver.HardwareAddr(ifindex)
		if err != nil {
			return runtimePlan{}, fmt.Errorf("resolve target ingress interface: %w", err)
		}
		if len(ingressMAC) != 6 {
			return runtimePlan{}, fmt.Errorf("server target_ingress needs an Ethernet interface, and interface %d has no Ethernet address", ifindex)
		}
		ingressIfindex = ifindex
	} else if sourceIP == server.Target.Addr() {
		ifindex, err = resolver.LoopbackIndex()
		if err != nil {
			return runtimePlan{}, fmt.Errorf("resolve local server target: %w", err)
		}
		if ifindex <= 0 {
			return runtimePlan{}, fmt.Errorf("resolve local server target: invalid loopback index %d", ifindex)
		}
	}
	attachIfindexes = append(attachIfindexes, ifindex)
	settings := dataplane.ServerSettings{
		Target:         server.Target,
		SourceIP:       sourceIP,
		Ifindex:        ifindex,
		ServerPorts:    server.Port,
		IngressIfindex: ingressIfindex,
		IngressMAC:     ingressMAC,
	}
	return runtimePlan{
		pinRoot:         defaultPinRoot + "/server",
		attachIfindexes: uniqueSortedPositive(attachIfindexes),
		server:          &settings,
	}, nil
}

// resolveRouterBridge finds the source address and the interface of the
// route to the target of a router bridge. A target on loopback takes the
// source 127.0.0.1, and a target on another address of this host takes that
// address. Both leave through the loopback interface, like a server target on
// this host.
func resolveRouterBridge(target netip.AddrPort, resolver routeResolver) (dataplane.RouterBridgeSettings, error) {
	name := config.RouterBridgeName(target)
	source := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	ifindex := 0
	var err error
	if !target.Addr().IsLoopback() {
		source, ifindex, err = resolver.Resolve(target.Addr(), "")
		if err != nil {
			return dataplane.RouterBridgeSettings{}, fmt.Errorf("resolve the route of the router %s: %w", name, err)
		}
	}
	if target.Addr().IsLoopback() || source == target.Addr() {
		ifindex, err = resolver.LoopbackIndex()
		if err != nil {
			return dataplane.RouterBridgeSettings{}, fmt.Errorf("resolve the route of the router %s: %w", name, err)
		}
	}
	if ifindex <= 0 {
		return dataplane.RouterBridgeSettings{}, fmt.Errorf("resolve the route of the router %s: invalid interface index %d", name, ifindex)
	}
	if !source.Is4() || source.IsUnspecified() {
		return dataplane.RouterBridgeSettings{}, fmt.Errorf("resolve the route of the router %s: no IPv4 source address", name)
	}
	return dataplane.RouterBridgeSettings{Target: target, Source: source, Ifindex: ifindex}, nil
}

func uniqueSortedPositive(values []int) []int {
	set := make(map[int]struct{}, len(values))
	for _, value := range values {
		if value > 0 {
			set[value] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(set))
}

// clientPathSettings is the dataplane form of a client path.
func clientPathSettings(path config.Path, advertisedIP netip.Addr, ifindex int, priority uint8) dataplane.PathSettings {
	return dataplane.PathSettings{
		DestinationIP: path.Server,
		SourceIP:      advertisedIP,
		Ifindex:       ifindex,
		ServerPort:    path.ServerPort,
		Transport:     path.Transport,
		Priority:      priority,
		ReturnIP:      path.ReturnIP,
		ReturnPrefix:  path.ReturnPrefix,
		Balance:       path.Balance,
		ProxyBridge:   path.ProxyBridge,
		SrcFirst:      path.SrcFirst,
		SrcLast:       path.SrcLast,
		Limit:         rateLimitOf(path),
	}
}

// groupRateShares returns the rate limits of the ingress paths of a group,
// whose first path is in slot first.
func groupRateShares(paths []config.Path, first int) []rateShare {
	shares := make([]rateShare, 0, len(paths))
	for index, path := range paths {
		shares = append(shares, rateShare{id: first + index, limit: rateLimitOf(path), members: len(candidateMembers(path))})
	}
	return shares
}
