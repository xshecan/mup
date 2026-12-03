//go:build !linux

package dataplane

import (
	"context"
	"net/netip"
	"time"

	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/protocol"
)

type Runtime struct{}

func Load(_ Config) (*Runtime, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Runtime) ConfigureClient(ClientSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ConfigureServer(ServerSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) RegisterPath(RegistrationSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) RevokeRegistration(ClientKey) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) PoolReady(netip.Addr, protocol.TransportID) (bool, error) {
	return false, ErrUnsupportedPlatform
}

func (*Runtime) ObservePool(netip.Addr, uint8, protocol.TransportID) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) Pools() []PoolInfo {
	return nil
}

func (*Runtime) Reflectors() ([]Reflector, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Runtime) SetPool(PoolKey, []netip.Addr, []bool) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ConfirmReflector(netip.Addr) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) PoolMembers(PoolKey) []netip.Addr {
	return nil
}

func (*Runtime) UpdatePathState(uint8, uint32) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) Sweep(uint64) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) Snapshot() (StatsSnapshot, error) {
	return StatsSnapshot{}, ErrUnsupportedPlatform
}

func (*Runtime) ConsumeEvents(context.Context, func(Event)) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) AttachClient([]int) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) AttachServer([]int) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) AttachServerEgress(int) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetPath(int, PathSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetIngressReflect(int, []netip.Addr, bool) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ClearPath(int) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetGroup(GroupSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetListener(ListenerSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) DeleteListener(netip.Addr, uint16) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetRouterKey(uint8, uint8, [32]byte) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ClearRouterKey(uint8) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetRouterBridge(uint8, RouterBridgeSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ClearRouterBridge(uint8) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ClientRoutes() ([]ClientRoute, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Runtime) ServerRoutes() ([]ServerRoute, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Runtime) Registrations() ([]Registration, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Runtime) RegisteredPaths() ([]RegisteredPath, error) {
	return nil, ErrUnsupportedPlatform
}

func (*Runtime) SetEgressPath(int, *EgressPathSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) EgressPathsSeen() ([MaxEgressPaths]time.Duration, error) {
	return [MaxEgressPaths]time.Duration{}, ErrUnsupportedPlatform
}

func (*Runtime) SetServerEgressPath(EgressPathEntry) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) DeleteServerEgressPath(ClientKey, uint16) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetServerEgressGroup(EgressGroupEntry) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) DeleteServerEgressGroup(ClientKey, uint16) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) Close() error {
	return nil
}

func (*Runtime) ConfigureBridge(BridgeSettings) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) SetBridgeAddresses([]netip.Addr) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) AttachBridge([]int) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) BridgeCounters() (BridgeCounters, error) {
	return BridgeCounters{}, ErrUnsupportedPlatform
}

func (*Runtime) ResetDrops() error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ClientPathCounters() ([config.MaxPaths]PathCounter, [MaxEgressPaths]PathCounter, error) {
	return [config.MaxPaths]PathCounter{}, [MaxEgressPaths]PathCounter{}, ErrUnsupportedPlatform
}

func (*Runtime) EnsureServerPathCounter(ClientKey, uint16, uint8) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) DeleteServerPathCounter(ClientKey, uint16, uint8) error {
	return ErrUnsupportedPlatform
}

func (*Runtime) ServerPathCounter(ClientKey, uint16, uint8) (PathCounter, bool, error) {
	return PathCounter{}, false, ErrUnsupportedPlatform
}
