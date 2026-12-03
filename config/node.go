package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// MaxNodes is the number of servers (groups) of a client. It mirrors the
// number of groups of the client dataplane, where a group is a node.
const MaxNodes = 8

// MaxRouterKeys is the number of router keys of a client, over all router
// entries. It mirrors the number of key slots of the client dataplane.
const MaxRouterKeys = 32

// serverName is the form of the name of a server entry.
var serverName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// validateRouterKeyName checks the form of the name of a router key. It has
// the form of a server name.
func validateRouterKeyName(name string) error {
	if !serverName.MatchString(name) {
		return fmt.Errorf("invalid key name %q: use 1 to 31 lowercase letters, digits, or hyphens, with a letter or a digit first", name)
	}
	return nil
}

// ValidateServerName checks the form of the name of a server entry: a
// lowercase letter or a digit, then at most 30 lowercase letters, digits, or
// hyphens.
func ValidateServerName(name string) error {
	if !serverName.MatchString(name) {
		return fmt.Errorf("invalid server name %q: use 1 to 31 lowercase letters, digits, or hyphens, with a letter or a digit first", name)
	}
	return nil
}

// Listen is a listen address of the client: a UDP port on one local IPv4
// address, or on every local address when IP is not valid. A zero port means
// no listen address.
type Listen struct {
	IP   netip.Addr
	Port uint16
}

// ParseListen parses PORT or IP:PORT. The IP 0.0.0.0 means any local address,
// so 0.0.0.0:PORT equals PORT.
func ParseListen(raw string) (Listen, error) {
	text := strings.TrimSpace(raw)
	usage := fmt.Errorf("invalid listen %q: use PORT or IPv4:PORT with a port between 1 and 65535", raw)
	portText := text
	var address netip.Addr
	if strings.Contains(text, ":") {
		host, port, err := net.SplitHostPort(text)
		if err != nil {
			return Listen{}, usage
		}
		address, err = netip.ParseAddr(host)
		if err != nil || !address.Is4() {
			return Listen{}, usage
		}
		portText = port
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Listen{}, usage
	}
	if address.IsUnspecified() {
		address = netip.Addr{}
	}
	return Listen{IP: address, Port: uint16(port)}, nil
}

// IsSet reports whether the listen address has a port.
func (l Listen) IsSet() bool {
	return l.Port != 0
}

// Any reports whether the address is every local address.
func (l Listen) Any() bool {
	return !l.IP.IsValid() || l.IP.IsUnspecified()
}

// String formats the address as PORT, or as IP:PORT for one local address.
func (l Listen) String() string {
	if l.Any() {
		return strconv.Itoa(int(l.Port))
	}
	return netip.AddrPortFrom(l.IP, l.Port).String()
}

// UnmarshalText reads PORT or IP:PORT from a configuration file.
func (l *Listen) UnmarshalText(text []byte) error {
	parsed, err := ParseListen(string(text))
	if err != nil {
		return err
	}
	*l = parsed
	return nil
}

// MarshalText writes the address in the form that ParseListen accepts.
func (l Listen) MarshalText() ([]byte, error) {
	return []byte(l.String()), nil
}

// validate checks the port and the address of a listen address that is set.
func (l Listen) validate() error {
	if l.Port == 0 {
		return errors.New("listen must be PORT or IPv4:PORT with a port between 1 and 65535")
	}
	if l.IP.IsValid() && !l.IP.Is4() {
		return fmt.Errorf("listen address %s must be an IPv4 address", l.IP)
	}
	return nil
}

// normal returns the address with any local address as the zero address, so
// two forms of any compare equal.
func (l Listen) normal() Listen {
	if l.Any() {
		return Listen{Port: l.Port}
	}
	return l
}

// overlaps reports whether two listen addresses take the same packets: the
// same port on the same IP, or on any IP and another IP.
func (l Listen) overlaps(other Listen) bool {
	return l.Port == other.Port && (l.Any() || other.Any() || l.IP == other.IP)
}

// Router is the shared listener of a client. A handshake initiation to Listen
// goes to the server or the router bridge whose key matches its mac1.
type Router struct {
	Listen  Listen        `yaml:"listen"`
	Servers []RouterEntry `yaml:"servers"`
}

// ServerKeys returns the router keys of a server, in the order of its
// entries. A server can have several entries, each with one key. A server
// without an entry has no keys.
func (r *Router) ServerKeys(server string) []RouterKey {
	if r == nil || server == "" {
		return nil
	}
	var keys []RouterKey
	for _, entry := range r.Servers {
		if !entry.IsBridge() && entry.Server == server {
			keys = append(keys, entry.AllKeys()...)
		}
	}
	return keys
}

// bridgeTargets returns the targets of the router bridges, each once, in the
// order of their first entry. The entries with one target form one router
// bridge.
func (r *Router) bridgeTargets() []netip.AddrPort {
	if r == nil {
		return nil
	}
	var targets []netip.AddrPort
	for _, entry := range r.Servers {
		if entry.IsBridge() && !slices.Contains(targets, entry.Bridge) {
			targets = append(targets, entry.Bridge)
		}
	}
	return targets
}

// bridgeKeys returns the router keys of the router bridge to target, in the
// order of its entries.
func (r *Router) bridgeKeys(target netip.AddrPort) []RouterKey {
	var keys []RouterKey
	for _, entry := range r.Servers {
		if entry.IsBridge() && entry.Bridge == target {
			keys = append(keys, entry.AllKeys()...)
		}
	}
	return keys
}

// RouterEntry gives a server, or a router bridge, the mac1 keys of its
// WireGuard servers. An entry has exactly one of Server and Bridge, and
// exactly one of Key and Keys. KeyName is the name of Key, and KeyNames holds
// the name of each key of Keys. A name is optional, and mupctl peers shows it
// for the peers of its key. A router bridge sends its peers straight to
// the WireGuard endpoint Bridge, without MUP paths or a MUP server, and the
// client does the NAT. Several entries can name one server or one target.
// Then the keys of all of them belong to that server or router bridge.
type RouterEntry struct {
	Server   string         `yaml:"server"`
	Bridge   netip.AddrPort `yaml:"bridge"`
	KeyName  string         `yaml:"name,omitempty"`
	Key      RouterKey      `yaml:"key"`
	Keys     []RouterKey    `yaml:"keys,omitempty"`
	KeyNames []string       `yaml:"-"`
}

// AllKeys returns the keys of the entry: Key, or else the keys of Keys.
func (e RouterEntry) AllKeys() []RouterKey {
	if !e.Key.IsZero() {
		return []RouterKey{e.Key}
	}
	return e.Keys
}

// AllKeyNames returns the name of each key of AllKeys. A key without a name
// has an empty name.
func (e RouterEntry) AllKeyNames() []string {
	if !e.Key.IsZero() {
		return []string{e.KeyName}
	}
	names := make([]string, len(e.Keys))
	copy(names, e.KeyNames)
	return names
}

// namedRouterKey is one item of the keys list of a router entry: a key, or a
// name and a key.
type namedRouterKey struct {
	Name string
	Key  RouterKey
}

// UnmarshalYAML reads h1:... or a mapping with name and key.
func (k *namedRouterKey) UnmarshalYAML(unmarshal func(any) error) error {
	var text string
	if err := unmarshal(&text); err == nil {
		key, err := ParseRouterKey(text)
		if err != nil {
			return err
		}
		*k = namedRouterKey{Key: key}
		return nil
	}
	var raw struct {
		Name string    `yaml:"name"`
		Key  RouterKey `yaml:"key"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	*k = namedRouterKey{Name: raw.Name, Key: raw.Key}
	return nil
}

// UnmarshalYAML reads a router entry, and the target of a router bridge as
// IPv4:PORT.
func (e *RouterEntry) UnmarshalYAML(unmarshal func(any) error) error {
	var raw struct {
		Server string           `yaml:"server"`
		Bridge string           `yaml:"bridge"`
		Name   string           `yaml:"name"`
		Key    RouterKey        `yaml:"key"`
		Keys   []namedRouterKey `yaml:"keys"`
	}
	if err := unmarshal(&raw); err != nil {
		return err
	}
	// An empty list stays an empty list, so the validation can tell it from
	// no list.
	*e = RouterEntry{Server: raw.Server, KeyName: raw.Name, Key: raw.Key}
	if raw.Keys != nil {
		e.Keys = make([]RouterKey, len(raw.Keys))
		e.KeyNames = make([]string, len(raw.Keys))
		for index, key := range raw.Keys {
			e.Keys[index], e.KeyNames[index] = key.Key, key.Name
		}
	}
	if raw.Bridge == "" {
		return nil
	}
	target, err := netip.ParseAddrPort(strings.TrimSpace(raw.Bridge))
	if err != nil {
		return fmt.Errorf("invalid router bridge %q: use IPv4:PORT", raw.Bridge)
	}
	e.Bridge = target
	return nil
}

// IsBridge reports whether the entry is a router bridge.
func (e RouterEntry) IsBridge() bool {
	return e.Bridge.IsValid()
}

// Name returns the name of the entry: the server name, or the display name
// of a router bridge.
func (e RouterEntry) Name() string {
	if e.IsBridge() {
		return RouterBridgeName(e.Bridge)
	}
	return e.Server
}

// RouterBridgeName is the display name of a router bridge: "bridge IP:PORT".
func RouterBridgeName(target netip.AddrPort) string {
	return "bridge " + target.String()
}

// RouterBridge is a router bridge of a client with its node ID and the keys
// of its entries.
type RouterBridge struct {
	Node   int
	Target netip.AddrPort
	Keys   []RouterKey
}

// Name returns the display name of the router bridge.
func (b RouterBridge) Name() string {
	return RouterBridgeName(b.Target)
}

// RouterBridges returns the router bridges of the client with their node IDs.
// The servers take the first IDs, by their index. The router bridges take
// the next IDs, in the order of their first router entry.
func (c Client) RouterBridges(router *Router) []RouterBridge {
	targets := router.bridgeTargets()
	bridges := make([]RouterBridge, 0, len(targets))
	for index, target := range targets {
		bridges = append(bridges, RouterBridge{Node: len(c.Groups) + index, Target: target, Keys: router.bridgeKeys(target)})
	}
	return bridges
}

// RouterSlot is one router key of a client, its name, and the node ID of its
// server or router bridge.
type RouterSlot struct {
	Node int
	Key  RouterKey
	Name string
}

// RouterSlots returns the router keys of a valid client, in the order of the
// router entries and of the keys of each entry. Each key has the node ID of
// its server or its router bridge.
func (c Client) RouterSlots(router *Router) []RouterSlot {
	if router == nil {
		return nil
	}
	nodes := make(map[string]int, len(c.Groups))
	for index, group := range c.Groups {
		nodes[group.Name] = index
	}
	for _, bridge := range c.RouterBridges(router) {
		nodes[bridge.Name()] = bridge.Node
	}
	slots := make([]RouterSlot, 0, len(router.Servers))
	for _, entry := range router.Servers {
		node, ok := nodes[entry.Name()]
		if !ok {
			continue
		}
		names := entry.AllKeyNames()
		for index, key := range entry.AllKeys() {
			slots = append(slots, RouterSlot{Node: node, Key: key, Name: names[index]})
		}
	}
	return slots
}

// routerKeyPrefix marks the version of the hashed key form.
const routerKeyPrefix = "h1:"

// RouterKey is the WireGuard mac1 key of the WireGuard server of a server
// entry: BLAKE2s-256("mac1----" || server public key). It is a one-way hash of
// the public key.
type RouterKey [32]byte

// ParseRouterKey reads h1: and the standard padded base64 of 32 bytes.
func ParseRouterKey(raw string) (RouterKey, error) {
	text := strings.TrimSpace(raw)
	encoded, ok := strings.CutPrefix(text, routerKeyPrefix)
	if !ok {
		return RouterKey{}, errors.New("this looks like a raw WireGuard key. Run mupctl hash-key PUBLIC_KEY and put the h1: value here")
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != len(RouterKey{}) {
		return RouterKey{}, fmt.Errorf("invalid router key %q: use h1: and the base64 of 32 bytes", raw)
	}
	return RouterKey(decoded), nil
}

// String formats the key as h1: and the standard padded base64.
func (k RouterKey) String() string {
	return routerKeyPrefix + base64.StdEncoding.EncodeToString(k[:])
}

// IsZero reports whether the key is unset.
func (k RouterKey) IsZero() bool {
	return k == RouterKey{}
}

// UnmarshalText reads a key in the form that ParseRouterKey accepts.
func (k *RouterKey) UnmarshalText(text []byte) error {
	parsed, err := ParseRouterKey(string(text))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

// MarshalText writes the key in the form that ParseRouterKey accepts.
func (k RouterKey) MarshalText() ([]byte, error) {
	return []byte(k.String()), nil
}

// WireListenPort returns the listen port that the group sends in its frames:
// its own listen port, or the port of the router when it has no listen of its
// own. The server names the group of a client by this port.
func (g Group) WireListenPort(router *Router) uint16 {
	if g.Listen.IsSet() || router == nil {
		return g.Listen.Port
	}
	return router.Listen.Port
}

// Listener is one distinct listen address of a client and the servers on it.
type Listener struct {
	Listen Listen
	// Servers are the node IDs on the address: the IDs of the servers, which
	// are their indexes in the configuration, in that order, and then the IDs
	// of the router bridges on the router listener.
	Servers []int
	// Routed is set on the router listener, where the mac1 of a handshake
	// initiation picks the server.
	Routed bool
}

// NodeMask returns the servers of the listener as a bit mask, with bit N for
// the server with ID N.
func (l Listener) NodeMask() uint8 {
	var mask uint8
	for _, server := range l.Servers {
		mask |= 1 << server
	}
	return mask
}

// Listeners returns the listen addresses of a valid client: first the router
// listener, if there is a router, with every server and router bridge of the
// router, then one
// unrouted listener for each server with its own listen, in the order of the
// servers. Any local address is a zero IP.
func (c Client) Listeners(router *Router) []Listener {
	var listeners []Listener
	if router != nil {
		routed := Listener{Listen: router.Listen.normal(), Routed: true}
		for index, group := range c.Groups {
			if len(router.ServerKeys(group.Name)) > 0 {
				routed.Servers = append(routed.Servers, index)
			}
		}
		for _, bridge := range c.RouterBridges(router) {
			routed.Servers = append(routed.Servers, bridge.Node)
		}
		listeners = append(listeners, routed)
	}
	for index, group := range c.Groups {
		if group.Listen.IsSet() {
			listeners = append(listeners, Listener{Listen: group.Listen.normal(), Servers: []int{index}})
		}
	}
	return listeners
}

// validateServers checks the names and the listen addresses of the servers,
// the router, and the server addresses of servers with one wire listen port.
func (c Client) validateServers(router *Router) error {
	if len(c.Groups) > MaxNodes {
		return fmt.Errorf("client has %d servers, and a client takes at most %d", len(c.Groups), MaxNodes)
	}
	if bridges := len(router.bridgeTargets()); len(c.Groups)+bridges > MaxNodes {
		return fmt.Errorf("client has %d servers and %d router bridges, and a client takes at most %d in all", len(c.Groups), bridges, MaxNodes)
	}
	names := make(map[string]bool, len(c.Groups))
	for _, group := range c.Groups {
		if err := ValidateServerName(group.Name); err != nil {
			return err
		}
		if names[group.Name] {
			return fmt.Errorf("client has the server %q twice", group.Name)
		}
		names[group.Name] = true
		if group.Listen.IsSet() || group.Listen.IP.IsValid() {
			if err := group.Listen.validate(); err != nil {
				return fmt.Errorf("server %s: %w", group.Name, err)
			}
		}
	}

	if router != nil {
		if err := router.validate(names); err != nil {
			return err
		}
	}

	for index, group := range c.Groups {
		if !group.Listen.IsSet() {
			if len(router.ServerKeys(group.Name)) == 0 {
				return fmt.Errorf("server %s needs a listen, or a router entry, or both", group.Name)
			}
			continue
		}
		// Any local address and one local address cannot share a port, because
		// the one address would take the packets of the other.
		if router != nil && group.Listen.overlaps(router.Listen) {
			return fmt.Errorf("server %s listens on %s, which overlaps the router listen %s", group.Name, group.Listen, router.Listen)
		}
		for _, earlier := range c.Groups[:index] {
			if earlier.Listen.IsSet() && earlier.Listen.overlaps(group.Listen) {
				return fmt.Errorf("server %s listens on %s and server %s on %s, but two servers cannot share a listen: use the router for that",
					earlier.Name, earlier.Listen, group.Name, group.Listen)
			}
		}
	}

	// The server names a group by the listen port of the client, so two groups
	// with one wire listen port cannot use the same server.
	for index, group := range c.Groups {
		port := group.WireListenPort(router)
		servers := group.serverIPs()
		for _, earlier := range c.Groups[:index] {
			if earlier.WireListenPort(router) != port {
				continue
			}
			for _, server := range earlier.serverIPs() {
				if slices.Contains(servers, server) {
					return fmt.Errorf("servers %s and %s both send the listen port %d and use the server %s, but a server knows one group for each listen port of a client",
						earlier.Name, group.Name, port, server)
				}
			}
		}
	}
	return nil
}

// validate checks the router listen and the router entries. names holds the
// names of the servers of the client.
func (r Router) validate(names map[string]bool) error {
	if err := r.Listen.validate(); err != nil {
		return fmt.Errorf("router: %w", err)
	}
	if len(r.Servers) == 0 {
		return errors.New("router needs at least one server")
	}
	// Entries with one server name, or with one router bridge target, form
	// one node with several keys.
	keys := make(map[RouterKey]RouterEntry, len(r.Servers))
	for index, entry := range r.Servers {
		switch {
		case entry.Server != "" && entry.Bridge.IsValid():
			return fmt.Errorf("router entry %d has a server and a bridge, and an entry has one of them", index+1)
		case entry.Bridge.IsValid():
			if err := validateRouterBridge(entry.Bridge); err != nil {
				return fmt.Errorf("router entry %d: %w", index+1, err)
			}
		case entry.Server != "":
			if !names[entry.Server] {
				return fmt.Errorf("router entry %d: the server %q does not exist", index+1, entry.Server)
			}
		default:
			return fmt.Errorf("router entry %d needs a server or a bridge", index+1)
		}
		switch {
		case !entry.Key.IsZero() && entry.Keys != nil:
			return fmt.Errorf("router entry of %s has key and keys, and an entry has one of them", entryLabel(entry))
		case entry.Keys != nil && len(entry.Keys) == 0:
			return fmt.Errorf("router entry of %s has an empty keys list", entryLabel(entry))
		case entry.Key.IsZero() && entry.Keys == nil:
			return fmt.Errorf("router entry of %s needs a key", entryLabel(entry))
		case entry.KeyName != "" && entry.Keys != nil:
			return fmt.Errorf("router entry of %s has name and keys: give each key of keys its own name", entryLabel(entry))
		}
		for _, name := range entry.AllKeyNames() {
			if name == "" {
				continue
			}
			if err := validateRouterKeyName(name); err != nil {
				return fmt.Errorf("router entry of %s: %w", entryLabel(entry), err)
			}
		}
		for _, key := range entry.AllKeys() {
			if key.IsZero() {
				return fmt.Errorf("router entry of %s needs a key", entryLabel(entry))
			}
			if other, exists := keys[key]; exists {
				switch {
				case other.Name() == entry.Name():
					return fmt.Errorf("router has the same key twice for %s", entryLabel(entry))
				case !other.IsBridge() && !entry.IsBridge():
					return fmt.Errorf("router entries of the servers %s and %s have the same key", other.Server, entry.Server)
				}
				return fmt.Errorf("router entries of %s and %s have the same key", entryLabel(other), entryLabel(entry))
			}
			keys[key] = entry
		}
	}
	if len(keys) > MaxRouterKeys {
		return fmt.Errorf("router has %d keys, and a router takes at most %d", len(keys), MaxRouterKeys)
	}
	return nil
}

// entryLabel names a router entry in an error: "server NAME" or the display
// name of a router bridge.
func entryLabel(entry RouterEntry) string {
	if entry.IsBridge() {
		return "the router " + entry.Name()
	}
	return "server " + entry.Server
}

// validateRouterBridge checks the target of a router bridge: an IPv4
// address that is not 0.0.0.0, and a port.
func validateRouterBridge(target netip.AddrPort) error {
	if !target.Addr().Is4() || target.Addr().IsUnspecified() {
		return fmt.Errorf("router bridge %s needs an IPv4 address other than 0.0.0.0", target)
	}
	if target.Port() == 0 {
		return fmt.Errorf("router bridge %s needs a port between 1 and 65535", target)
	}
	return nil
}

// serverIPs returns the server addresses of every ingress and egress path of
// the group: the address of each path and the server that a bridge path names.
func (g Group) serverIPs() []netip.Addr {
	var servers []netip.Addr
	add := func(address netip.Addr) {
		if address.IsValid() && !slices.Contains(servers, address) {
			servers = append(servers, address)
		}
	}
	for _, paths := range [][]Path{g.Paths, g.EgressPaths} {
		for _, path := range paths {
			add(path.Server)
			add(path.NamedServer)
		}
	}
	return servers
}
