package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Several router entries with one server name, or one router bridge target,
// form one node with several keys.
func TestLoadRouterWithSeveralKeysForOneNode(t *testing.T) {
	t.Parallel()

	app, err := Load(writeFile(t, fmt.Sprintf(`
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
    - server: beta
      routes: [198.51.100.2:5000/udp]
router:
  listen: 51820
  servers:
    - server: alpha
      key: %s
    - bridge: 127.0.0.1:51830
      key: %s
    - server: alpha
      key: %s
    - server: beta
      key: %s
    - bridge: 127.0.0.1:51830
      key: %s
    - server: alpha
      key: %s
`, testKey(1), testKey(2), testKey(3), testKey(4), testKey(5), testKey(6))))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	router := app.Router
	if keys := router.ServerKeys("alpha"); !slices.Equal(keys, []RouterKey{testKey(1), testKey(3), testKey(6)}) {
		t.Fatalf("ServerKeys(alpha) = %v", keys)
	}
	if keys := router.ServerKeys("beta"); !slices.Equal(keys, []RouterKey{testKey(4)}) {
		t.Fatalf("ServerKeys(beta) = %v", keys)
	}
	target := netip.MustParseAddrPort("127.0.0.1:51830")
	wantBridges := []RouterBridge{{Node: 2, Target: target, Keys: []RouterKey{testKey(2), testKey(5)}}}
	if bridges := app.Client.RouterBridges(router); !reflect.DeepEqual(bridges, wantBridges) {
		t.Fatalf("router bridges = %#v, want %#v", bridges, wantBridges)
	}
	listeners := app.Client.Listeners(router)
	if len(listeners) != 1 || !listeners[0].Routed || !slices.Equal(listeners[0].Servers, []int{0, 1, 2}) {
		t.Fatalf("listeners = %#v", listeners)
	}
	// One slot for each entry, in the order of the entries.
	wantSlots := []RouterSlot{
		{Node: 0, Key: testKey(1)}, {Node: 2, Key: testKey(2)}, {Node: 0, Key: testKey(3)},
		{Node: 1, Key: testKey(4)}, {Node: 2, Key: testKey(5)}, {Node: 0, Key: testKey(6)},
	}
	if slots := app.Client.RouterSlots(router); !slices.Equal(slots, wantSlots) {
		t.Fatalf("router slots = %v, want %v", slots, wantSlots)
	}
	if slots := app.Client.RouterSlots(nil); slots != nil {
		t.Fatalf("router slots without a router = %v", slots)
	}
}

func TestRouterKeyLimits(t *testing.T) {
	t.Parallel()

	alpha := group(t, "alpha", "", "198.51.100.1:5000/udp")
	routerWith := func(count int) *Router {
		router := &Router{Listen: Listen{Port: 51820}}
		for index := range count {
			router.Servers = append(router.Servers, RouterEntry{Server: "alpha", Key: testKey(byte(index + 1))})
		}
		return router
	}
	if err := testClient(t, alpha).ValidateWithRouter(routerWith(MaxRouterKeys)); err != nil {
		t.Fatalf("ValidateWithRouter with %d keys: %v", MaxRouterKeys, err)
	}
	err := testClient(t, alpha).ValidateWithRouter(routerWith(MaxRouterKeys + 1))
	if want := "router has 33 keys, and a router takes at most 32"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("ValidateWithRouter with 33 keys = %v, want one with %q", err, want)
	}

	// Keys stay unique over every entry, the entries of one node included.
	beta := group(t, "beta", "", "198.51.100.2:5000/udp")
	duplicate := &Router{Listen: Listen{Port: 51820}, Servers: []RouterEntry{
		{Server: "alpha", Key: testKey(1)}, {Server: "alpha", Key: testKey(2)}, {Server: "beta", Key: testKey(2)},
	}}
	err = testClient(t, alpha, beta).ValidateWithRouter(duplicate)
	if want := "router entries of the servers alpha and beta have the same key"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("ValidateWithRouter with a shared key = %v, want one with %q", err, want)
	}
}

// An entry can bring a list of keys. The keys of every entry of one server
// or one router bridge join, in the order of the entries and the lists.
func TestLoadRouterEntriesWithKeyLists(t *testing.T) {
	t.Parallel()

	app, err := Load(writeFile(t, fmt.Sprintf(`
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
    - server: beta
      routes: [198.51.100.2:5000/udp]
router:
  listen: 51820
  servers:
    - server: alpha
      keys:
        - %s
        - %s
    - server: beta
      key: %s
    - bridge: 127.0.0.1:51830
      keys:
        - %s
    - server: alpha
      key: %s
`, testKey(1), testKey(2), testKey(3), testKey(4), testKey(5))))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	router := app.Router
	if keys := router.ServerKeys("alpha"); !slices.Equal(keys, []RouterKey{testKey(1), testKey(2), testKey(5)}) {
		t.Fatalf("ServerKeys(alpha) = %v", keys)
	}
	if keys := router.ServerKeys("beta"); !slices.Equal(keys, []RouterKey{testKey(3)}) {
		t.Fatalf("ServerKeys(beta) = %v", keys)
	}
	target := netip.MustParseAddrPort("127.0.0.1:51830")
	wantBridges := []RouterBridge{{Node: 2, Target: target, Keys: []RouterKey{testKey(4)}}}
	if bridges := app.Client.RouterBridges(router); !reflect.DeepEqual(bridges, wantBridges) {
		t.Fatalf("router bridges = %#v, want %#v", bridges, wantBridges)
	}
	wantSlots := []RouterSlot{
		{Node: 0, Key: testKey(1)}, {Node: 0, Key: testKey(2)}, {Node: 1, Key: testKey(3)},
		{Node: 2, Key: testKey(4)}, {Node: 0, Key: testKey(5)},
	}
	if slots := app.Client.RouterSlots(router); !slices.Equal(slots, wantSlots) {
		t.Fatalf("router slots = %v, want %v", slots, wantSlots)
	}
}

func TestLoadRejectsBadKeyLists(t *testing.T) {
	t.Parallel()

	const head = "client:\n  advertise: 192.0.2.10\n  servers:\n    - server: alpha\n      routes: [198.51.100.1:5000/udp]\n" +
		"    - server: beta\n      routes: [198.51.100.2:5000/udp]\nrouter:\n  listen: 51820\n  servers:\n"
	var many strings.Builder
	for index := range MaxRouterKeys {
		fmt.Fprintf(&many, "        - %s\n", testKey(byte(index+1)))
	}
	tests := map[string]struct{ entries, want string }{
		"key and keys": {fmt.Sprintf("    - server: alpha\n      key: %s\n      keys: [%s]\n", testKey(1), testKey(2)),
			"router entry of server alpha has key and keys, and an entry has one of them"},
		"empty keys":      {"    - server: alpha\n      keys: []\n", "router entry of server alpha has an empty keys list"},
		"null keys":       {"    - server: alpha\n      keys:\n", "router entry of server alpha needs a key"},
		"empty on bridge": {"    - bridge: 127.0.0.1:51830\n      keys: []\n", "router entry of the router bridge 127.0.0.1:51830 has an empty keys list"},
		"raw key in keys": {"    - server: alpha\n      keys: [" + strings.TrimPrefix(testKey(1).String(), "h1:") + "]\n", "raw WireGuard key"},
		"same key in one list": {fmt.Sprintf("    - server: alpha\n      keys: [%s, %s]\n", testKey(1), testKey(1)),
			"router has the same key twice for server alpha"},
		"key of a list in another entry": {fmt.Sprintf("    - server: alpha\n      keys: [%s, %s]\n    - server: beta\n      key: %s\n", testKey(1), testKey(2), testKey(2)),
			"router entries of the servers alpha and beta have the same key"},
		"33 keys over lists": {"    - server: alpha\n      keys:\n" + many.String() + fmt.Sprintf("    - server: beta\n      key: %s\n", testKey(200)),
			"router has 33 keys, and a router takes at most 32"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeFile(t, head+test.entries))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load error = %v, want one with %q", err, test.want)
			}
		})
	}
	// 32 keys over two entries are fine.
	content := head + "    - server: alpha\n      keys:\n" + strings.Join(strings.SplitAfter(many.String(), "\n")[:MaxRouterKeys-1], "") +
		fmt.Sprintf("    - server: beta\n      key: %s\n", testKey(200))
	if _, err := Load(writeFile(t, content)); err != nil {
		t.Fatalf("Load with %d keys: %v", MaxRouterKeys, err)
	}
}

// A key of the keys list can be a mapping with a name, and an entry with one
// key can name it with name. Each router slot carries the name of its key.
func TestLoadRouterKeyNames(t *testing.T) {
	t.Parallel()

	app, err := Load(writeFile(t, fmt.Sprintf(`
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
router:
  listen: 51820
  servers:
    - server: alpha
      keys:
        - name: one
          key: %s
        - %s
    - bridge: 127.0.0.1:51830
      name: far
      key: %s
`, testKey(1), testKey(2), testKey(3))))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := []RouterSlot{
		{Node: 0, Key: testKey(1), Name: "one"},
		{Node: 0, Key: testKey(2)},
		{Node: 1, Key: testKey(3), Name: "far"},
	}
	if slots := app.Client.RouterSlots(app.Router); !reflect.DeepEqual(slots, want) {
		t.Fatalf("router slots = %#v, want %#v", slots, want)
	}
}

func TestLoadRejectsBadRouterKeyNames(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		entry string
		want  string
	}{
		"name with keys": {fmt.Sprintf("name: one\n      keys: [%s]", testKey(1)), "give each key of keys its own name"},
		"bad name":       {fmt.Sprintf("keys:\n        - name: One_1\n          key: %s", testKey(1)), `invalid key name "One_1"`},
		"raw key":        {"keys:\n        - name: one\n          key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "mupctl hash-key"},
		"raw key item":   {"keys: [AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=]", "mupctl hash-key"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(writeFile(t, `
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
router:
  listen: 51820
  servers:
    - server: alpha
      `+test.entry+"\n"))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load error = %v, want %q", err, test.want)
			}
		})
	}
}
