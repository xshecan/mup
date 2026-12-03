package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestLoadRouterBridges(t *testing.T) {
	t.Parallel()

	app, err := Load(writeFile(t, fmt.Sprintf(`
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
    - server: beta
      listen: 51825
      routes: [198.51.100.2:5000/udp]
router:
  listen: 51820
  servers:
    - bridge: 127.0.0.1:51830
      key: %s
    - server: alpha
      key: %s
    - bridge: 198.51.100.9:51820
      key: %s
`, testKey(1), testKey(2), testKey(3))))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	local := netip.MustParseAddrPort("127.0.0.1:51830")
	remote := netip.MustParseAddrPort("198.51.100.9:51820")
	router := app.Router
	if want := []RouterEntry{{Bridge: local, Key: testKey(1)}, {Server: "alpha", Key: testKey(2)}, {Bridge: remote, Key: testKey(3)}}; !reflect.DeepEqual(router.Servers, want) {
		t.Fatalf("router entries = %#v", router.Servers)
	}
	if keys := router.ServerKeys("alpha"); !slices.Equal(keys, []RouterKey{testKey(2)}) {
		t.Fatalf("ServerKeys(alpha) = %v", keys)
	}
	if keys := router.ServerKeys(""); keys != nil {
		t.Fatalf("ServerKeys of an empty name = %v, want none", keys)
	}
	if name := router.Servers[0].Name(); name != "bridge 127.0.0.1:51830" {
		t.Fatalf("name = %q", name)
	}
	// The bridges take the node IDs after the servers, in their order.
	want := []RouterBridge{{Node: 2, Target: local, Keys: []RouterKey{testKey(1)}}, {Node: 3, Target: remote, Keys: []RouterKey{testKey(3)}}}
	if got := app.Client.RouterBridges(router); !reflect.DeepEqual(got, want) {
		t.Fatalf("router bridges = %#v, want %#v", got, want)
	}
	listeners := app.Client.Listeners(router)
	if len(listeners) != 2 || !listeners[0].Routed || !slices.Equal(listeners[0].Servers, []int{0, 2, 3}) || listeners[0].NodeMask() != 0b1101 {
		t.Fatalf("listeners = %#v", listeners)
	}
	if got := app.Client.RouterBridges(nil); len(got) != 0 {
		t.Fatalf("router bridges without a router = %#v", got)
	}
}

func TestRouterBridgeErrors(t *testing.T) {
	t.Parallel()

	alpha := group(t, "alpha", "", "198.51.100.1:5000/udp")
	listened := group(t, "alpha", "51821", "198.51.100.1:5000/udp")
	bridge := func(target string, seed byte) RouterEntry {
		return RouterEntry{Bridge: netip.MustParseAddrPort(target), Key: testKey(seed)}
	}
	routerWith := func(entries ...RouterEntry) *Router {
		return &Router{Listen: Listen{Port: 51820}, Servers: entries}
	}
	seven := make([]Group, 0, 7)
	for index := range 7 {
		seven = append(seven, group(t, fmt.Sprintf("n%d", index), fmt.Sprint(51821+index), fmt.Sprintf("198.51.100.%d:5000/udp", index+1)))
	}

	good := map[string]struct {
		groups []Group
		router *Router
	}{
		"only a bridge on the router":                {[]Group{listened}, routerWith(bridge("127.0.0.1:51830", 1))},
		"a server and a bridge":                      {[]Group{alpha}, routerWith(RouterEntry{Server: "alpha", Key: testKey(1)}, bridge("127.0.0.1:51830", 2))},
		"two bridges on one IP":                      {[]Group{listened}, routerWith(bridge("127.0.0.1:51830", 1), bridge("127.0.0.1:51831", 2))},
		"a bridge to the router listen":              {[]Group{listened}, routerWith(bridge("127.0.0.1:51820", 1))},
		"seven servers and one bridge":               {seven, routerWith(bridge("127.0.0.1:51830", 1))},
		"a bridge to another local port":             {[]Group{listened}, routerWith(bridge("192.0.2.10:51821", 1))},
		"two entries for one target":                 {[]Group{listened}, routerWith(bridge("127.0.0.1:51830", 1), bridge("127.0.0.1:51830", 2))},
		"seven servers and one bridge with two keys": {seven, routerWith(bridge("127.0.0.1:51830", 1), bridge("127.0.0.1:51830", 2))},
	}
	for name, test := range good {
		t.Run(name, func(t *testing.T) {
			if err := testClient(t, test.groups...).ValidateWithRouter(test.router); err != nil {
				t.Fatalf("ValidateWithRouter: %v", err)
			}
		})
	}

	bad := map[string]struct {
		groups []Group
		router *Router
		want   string
	}{
		"server and bridge": {[]Group{alpha}, routerWith(RouterEntry{Server: "alpha", Bridge: netip.MustParseAddrPort("127.0.0.1:51830"), Key: testKey(1)}),
			"router entry 1 has a server and a bridge, and an entry has one of them"},
		"neither": {[]Group{listened}, routerWith(RouterEntry{Key: testKey(1)}), "router entry 1 needs a server or a bridge"},
		"same key twice for a bridge": {[]Group{listened}, routerWith(bridge("127.0.0.1:51830", 1), bridge("127.0.0.1:51830", 1)),
			"router has the same key twice for the router bridge 127.0.0.1:51830"},
		"same key as a server": {[]Group{alpha}, routerWith(RouterEntry{Server: "alpha", Key: testKey(1)}, bridge("127.0.0.1:51830", 1)),
			"router entries of server alpha and the router bridge 127.0.0.1:51830 have the same key"},
		"same key on two bridges": {[]Group{listened}, routerWith(bridge("127.0.0.1:51830", 1), bridge("127.0.0.1:51831", 1)),
			"router entries of the router bridge 127.0.0.1:51830 and the router bridge 127.0.0.1:51831 have the same key"},
		"no key":       {[]Group{listened}, routerWith(RouterEntry{Bridge: netip.MustParseAddrPort("127.0.0.1:51830")}), "router entry of the router bridge 127.0.0.1:51830 needs a key"},
		"zero port":    {[]Group{listened}, routerWith(bridge("127.0.0.1:0", 1)), "router bridge 127.0.0.1:0 needs a port"},
		"any address":  {[]Group{listened}, routerWith(bridge("0.0.0.0:51830", 1)), "needs an IPv4 address other than 0.0.0.0"},
		"IPv6 address": {[]Group{listened}, routerWith(bridge("[2001:db8::1]:51830", 1)), "needs an IPv4 address"},
		"seven servers and two bridges": {seven, routerWith(bridge("127.0.0.1:51830", 1), bridge("127.0.0.1:51831", 2)),
			"client has 7 servers and 2 router bridges, and a client takes at most 8 in all"},
	}
	for name, test := range bad {
		t.Run(name, func(t *testing.T) {
			err := testClient(t, test.groups...).ValidateWithRouter(test.router)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateWithRouter error = %v, want one with %q", err, test.want)
			}
		})
	}
}

func TestLoadRejectsBadRouterBridges(t *testing.T) {
	t.Parallel()

	const head = "client:\n  advertise: 192.0.2.10\n  servers:\n    - server: alpha\n      listen: 51821\n      routes: [198.51.100.1:5000/udp]\nrouter:\n  listen: 51820\n  servers:\n"
	for name, test := range map[string]struct{ entry, want string }{
		"host name":  {"    - bridge: wg.example:51830\n      key: " + testKey(1).String() + "\n", "wg.example"},
		"no port":    {"    - bridge: 127.0.0.1\n      key: " + testKey(1).String() + "\n", "127.0.0.1"},
		"both":       {"    - bridge: 127.0.0.1:51830\n      server: alpha\n      key: " + testKey(1).String() + "\n", "has a server and a bridge"},
		"no target":  {"    - key: " + testKey(1).String() + "\n", "needs a server or a bridge"},
		"raw key":    {"    - bridge: 127.0.0.1:51830\n      key: " + strings.TrimPrefix(testKey(1).String(), "h1:") + "\n", "raw WireGuard key"},
		"unknown":    {"    - bridge: 127.0.0.1:51830\n      key: " + testKey(1).String() + "\n      via: 1\n", "via"},
		"zero port":  {"    - bridge: 127.0.0.1:0\n      key: " + testKey(1).String() + "\n", "needs a port"},
		"IPv6 brack": {"    - bridge: '[2001:db8::1]:51830'\n      key: " + testKey(1).String() + "\n", "needs an IPv4 address"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeFile(t, head+test.entry))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load error = %v, want one with %q", err, test.want)
			}
		})
	}
}
