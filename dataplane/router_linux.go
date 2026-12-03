//go:build linux

package dataplane

import (
	"errors"
	"fmt"
	"net/netip"
)

// SetListener writes one listen address of the client and its nodes.
func (r *Runtime) SetListener(listener ListenerSettings) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("set listener: MUP dataplane is closed")
	}
	return applyListener(r.objects.ClientListeners, listener)
}

// DeleteListener removes one listen address. An invalid IP or 0.0.0.0 names
// the listener of any local address. A listener that does not exist is no
// error.
func (r *Runtime) DeleteListener(ip netip.Addr, port uint16) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("delete listener: MUP dataplane is closed")
	}
	key, err := listenerKey(ip, port)
	if err != nil {
		return err
	}
	if err := deleteEntry(r.objects.ClientListeners, key); err != nil {
		return fmt.Errorf("delete listener %s: %w", listenerName(ip, port), err)
	}
	return nil
}

// SetRouterKey writes the router key of a node. key is the mac1 key of the
// WireGuard server of the node (see router.Mac1Key).
func (r *Runtime) SetRouterKey(node uint8, key [32]byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("set router key: MUP dataplane is closed")
	}
	return applyRouterKey(r.objects.RouterKeys, node, key)
}

// ClearRouterKey removes the router key of a node, so a routed listener
// sends no handshake initiation to it.
func (r *Runtime) ClearRouterKey(node uint8) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("clear router key: MUP dataplane is closed")
	}
	return clearRouterKey(r.objects.RouterKeys, node)
}

// SetRouterBridge writes the router bridge of a node, which sends the peers
// of the node straight to the target of the bridge. The node needs no group.
func (r *Runtime) SetRouterBridge(node uint8, bridge RouterBridgeSettings) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("set router bridge: MUP dataplane is closed")
	}
	return setRouterBridge(r.objects.RouterBridges, r.objects.RouterBridgeByTarget, node, bridge)
}

// ClearRouterBridge removes the router bridge of a node and its target. A
// node without a bridge is no error.
func (r *Runtime) ClearRouterBridge(node uint8) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("clear router bridge: MUP dataplane is closed")
	}
	return clearRouterBridge(r.objects.RouterBridges, r.objects.RouterBridgeByTarget, node)
}
