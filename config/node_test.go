package config

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestParseListen(t *testing.T) {
	t.Parallel()

	valid := map[string]struct {
		want Listen
		text string
	}{
		"51820":            {Listen{Port: 51820}, "51820"},
		" 51820 ":          {Listen{Port: 51820}, "51820"},
		"0.0.0.0:51820":    {Listen{Port: 51820}, "51820"},
		"192.0.2.10:51820": {Listen{IP: netip.MustParseAddr("192.0.2.10"), Port: 51820}, "192.0.2.10:51820"},
		"65535":            {Listen{Port: 65535}, "65535"},
	}
	for raw, test := range valid {
		got, err := ParseListen(raw)
		if err != nil || got != test.want || got.String() != test.text {
			t.Fatalf("ParseListen(%q) = %#v (%s), %v, want %#v (%s)", raw, got, got, err, test.want, test.text)
		}
		text, _ := got.MarshalText()
		var back Listen
		if err := back.UnmarshalText(text); err != nil || back != got {
			t.Fatalf("round trip of %q = %#v, %v", raw, back, err)
		}
	}
	if !(Listen{Port: 1}).Any() || !(Listen{IP: netip.IPv4Unspecified(), Port: 1}).Any() || (Listen{IP: netip.MustParseAddr("192.0.2.10"), Port: 1}).Any() {
		t.Fatal("Any is wrong")
	}
	for _, raw := range []string{
		"", "0", "70000", "-1", "port", "192.0.2.10", "192.0.2.10:", "192.0.2.10:0",
		"[2001:db8::1]:51820", "[::]:51820", "host:51820", ":51820", "192.0.2.10:51820:1",
	} {
		if _, err := ParseListen(raw); err == nil {
			t.Fatalf("ParseListen(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestParseRouterKey(t *testing.T) {
	t.Parallel()

	var key RouterKey
	for index := range key {
		key[index] = byte(index * 7)
	}
	text := key.String()
	if !strings.HasPrefix(text, "h1:") {
		t.Fatalf("String = %q", text)
	}
	parsed, err := ParseRouterKey(text)
	if err != nil || parsed != key {
		t.Fatalf("ParseRouterKey(%q) = %v, %v", text, parsed, err)
	}
	var unmarshaled RouterKey
	if err := unmarshaled.UnmarshalText([]byte(text)); err != nil || unmarshaled != key {
		t.Fatalf("UnmarshalText = %v, %v", unmarshaled, err)
	}

	raw := base64.StdEncoding.EncodeToString(key[:])
	_, err = ParseRouterKey(raw)
	const rawError = "this looks like a raw WireGuard key. Run mupctl hash-key PUBLIC_KEY and put the h1: value here"
	if err == nil || err.Error() != rawError {
		t.Fatalf("ParseRouterKey of a raw key = %v, want %q", err, rawError)
	}
	for _, bad := range []string{
		"h1:", "h1:" + base64.StdEncoding.EncodeToString(key[:31]),
		"h1:" + base64.StdEncoding.EncodeToString(append(key[:], 1)),
		"h1:" + base64.RawStdEncoding.EncodeToString(key[:]),
		"h1:" + base64.URLEncoding.EncodeToString(slices.Repeat([]byte{0xfb}, 32)),
		"h1:" + strings.Repeat("!", 44), "H1:" + raw, "h2:" + raw,
	} {
		if _, err := ParseRouterKey(bad); err == nil {
			t.Fatalf("ParseRouterKey(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestValidateServerName(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"alpha", "beta", "default", "0", "a-b-1", "a" + strings.Repeat("-", 30)} {
		if err := ValidateServerName(name); err != nil {
			t.Fatalf("ValidateServerName(%q): %v", name, err)
		}
	}
	for _, name := range []string{"", "-a", "Alpha", "a_b", "a.b", "a b", strings.Repeat("a", 32), "é"} {
		if err := ValidateServerName(name); err == nil {
			t.Fatalf("ValidateServerName(%q) unexpectedly succeeded", name)
		}
	}
}

// testKey returns a router key that differs for each seed.
func testKey(seed byte) RouterKey {
	var key RouterKey
	for index := range key {
		key[index] = seed + byte(index)
	}
	return key
}

// routerOf returns a router on listen with an entry for each server.
func routerOf(t *testing.T, listen string, servers ...string) *Router {
	t.Helper()
	address, err := ParseListen(listen)
	if err != nil {
		t.Fatalf("ParseListen(%q): %v", listen, err)
	}
	router := &Router{Listen: address}
	for index, server := range servers {
		router.Servers = append(router.Servers, RouterEntry{Server: server, Key: testKey(byte(index + 1))})
	}
	return router
}

func TestLoadServersAndRouter(t *testing.T) {
	t.Parallel()

	app, err := Load(writeFile(t, fmt.Sprintf(`
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      listen: 51825
      routes: [198.51.100.1:5000/udp]
    - server: beta
      routes: [198.51.100.2:5000/udp]
    - server: local
      listen: 192.0.2.10:51821
      routes: [198.51.100.3:5000/udp]
router:
  listen: 0.0.0.0:51820
  servers:
    - server: alpha
      key: %s
    - server: beta
      key: %s
`, testKey(1), testKey(2))))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	groups := app.Client.Groups
	if len(groups) != 3 || groups[0].Name != "alpha" || groups[1].Name != "beta" || groups[2].Name != "local" {
		t.Fatalf("groups = %#v", groups)
	}
	if groups[0].Listen != (Listen{Port: 51825}) || groups[1].Listen.IsSet() ||
		groups[2].Listen != (Listen{IP: netip.MustParseAddr("192.0.2.10"), Port: 51821}) {
		t.Fatalf("listens = %v %v %v", groups[0].Listen, groups[1].Listen, groups[2].Listen)
	}
	router := app.Router
	want := []RouterEntry{{Server: "alpha", Key: testKey(1)}, {Server: "beta", Key: testKey(2)}}
	if router == nil || router.Listen != (Listen{Port: 51820}) || !reflect.DeepEqual(router.Servers, want) {
		t.Fatalf("router = %#v", router)
	}
	if keys := router.ServerKeys("beta"); !slices.Equal(keys, []RouterKey{testKey(2)}) {
		t.Fatalf("ServerKeys(beta) = %v", keys)
	}
	if keys := router.ServerKeys("local"); keys != nil {
		t.Fatalf("ServerKeys(local) = %v, want none", keys)
	}
	for index, port := range []uint16{51825, 51820, 51821} {
		if got := groups[index].WireListenPort(router); got != port {
			t.Fatalf("WireListenPort of %s = %d, want %d", groups[index].Name, got, port)
		}
	}
	listeners := app.Client.Listeners(router)
	wantListeners := []Listener{
		{Listen: Listen{Port: 51820}, Servers: []int{0, 1}, Routed: true},
		{Listen: Listen{Port: 51825}, Servers: []int{0}},
		{Listen: Listen{IP: netip.MustParseAddr("192.0.2.10"), Port: 51821}, Servers: []int{2}},
	}
	if !slices.EqualFunc(listeners, wantListeners, func(a, b Listener) bool {
		return a.Listen == b.Listen && a.Routed == b.Routed && slices.Equal(a.Servers, b.Servers)
	}) {
		t.Fatalf("listeners = %#v", listeners)
	}
	if listeners[0].NodeMask() != 0b011 || listeners[2].NodeMask() != 0b100 {
		t.Fatalf("masks = %b %b", listeners[0].NodeMask(), listeners[2].NodeMask())
	}
	if got := app.Client.Listeners(nil); len(got) != 2 || got[0].Routed {
		t.Fatalf("listeners without a router = %#v", got)
	}
}

func TestLoadRejectsServerAndRouterErrors(t *testing.T) {
	t.Parallel()

	const servers = `
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
`
	const server = "server:\n  port: 5000\n  target: 198.51.100.7:51820\n"
	raw := base64.StdEncoding.EncodeToString(make([]byte, 32))
	entry := func(key string) string {
		return servers + "router:\n  listen: 51820\n  servers:\n    - server: alpha\n      key: " + key + "\n"
	}
	tests := map[string]struct {
		content string
		want    string
	}{
		"old nodes key":    {"client:\n  advertise: 192.0.2.10\n  nodes:\n    - server: alpha\n      listen: 51820\n      routes: [198.51.100.1:5000/udp]\n", "nodes"},
		"old node key":     {"client:\n  advertise: 192.0.2.10\n  servers:\n    - node: alpha\n      listen: 51820\n      routes: [198.51.100.1:5000/udp]\n", "node"},
		"old port key":     {"client:\n  advertise: 192.0.2.10\n  servers:\n    - server: alpha\n      port: 51820\n      routes: [198.51.100.1:5000/udp]\n", "port"},
		"no listen":        {servers, "server alpha needs a listen, or a router entry, or both"},
		"no name":          {"client:\n  advertise: 192.0.2.10\n  servers:\n    - listen: 51820\n      routes: [198.51.100.1:5000/udp]\n", `invalid server name ""`},
		"bad listen":       {"client:\n  advertise: 192.0.2.10\n  servers:\n    - server: alpha\n      listen: 70000\n      routes: [198.51.100.1:5000/udp]\n", "invalid listen"},
		"router list":      {servers + "router:\n  - server: alpha\n    key: " + testKey(1).String() + "\n", "router"},
		"router no listen": {servers + "router:\n  servers:\n    - server: alpha\n      key: " + testKey(1).String() + "\n", "router: listen must be PORT"},
		"router bad listen": {servers + "router:\n  listen: 0.0.0.0\n  servers:\n    - server: alpha\n      key: " + testKey(1).String() + "\n",
			"invalid listen"},
		"router no servers":  {servers + "router:\n  listen: 51820\n", "router needs at least one server"},
		"raw router key":     {entry(raw), "this looks like a raw WireGuard key. Run mupctl hash-key PUBLIC_KEY and put the h1: value here"},
		"short key":          {entry("h1:AAAA"), "invalid router key"},
		"no key":             {servers + "router:\n  listen: 51820\n  servers:\n    - server: alpha\n", "router entry of server alpha needs a key"},
		"unknown entry key":  {entry(testKey(1).String()) + "      hash: 1\n", "hash"},
		"unknown router key": {entry(testKey(1).String()) + "  extra: 1\n", "extra"},
		"router alone": {server + "router:\n  listen: 51820\n  servers:\n    - server: alpha\n      key: " + testKey(1).String() + "\n",
			"router needs a client"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeFile(t, test.content))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("Load error = %v, want one with %q", err, test.want)
			}
		})
	}
}

// group returns a group with routes. An empty listen means none.
func group(t *testing.T, name string, listen string, routes ...string) Group {
	t.Helper()
	var address Listen
	if listen != "" {
		var err error
		if address, err = ParseListen(listen); err != nil {
			t.Fatalf("ParseListen(%q): %v", listen, err)
		}
	}
	return Group{Name: name, Listen: address, Paths: testPaths(t, routes...)}
}

func TestClientValidateServersAndRouter(t *testing.T) {
	t.Parallel()

	alpha := group(t, "alpha", "", "198.51.100.1:5000/udp")
	beta := group(t, "beta", "", "198.51.100.2:5000/udp")
	nine := make([]Group, 0, 9)
	for index := range 9 {
		nine = append(nine, group(t, fmt.Sprintf("n%d", index), fmt.Sprint(51821+index), fmt.Sprintf("198.51.100.%d:5000/udp", index+1)))
	}

	good := map[string]struct {
		groups []Group
		router *Router
	}{
		"servers only through the router": {[]Group{alpha, beta}, routerOf(t, "51820", "alpha", "beta")},
		"a listen and a router entry": {[]Group{group(t, "alpha", "51825", "198.51.100.1:5000/udp"), beta},
			routerOf(t, "51820", "alpha", "beta")},
		"one server on the router":     {[]Group{alpha, group(t, "beta", "51821", "198.51.100.2:5000/udp")}, routerOf(t, "51820", "alpha")},
		"one server, router as filter": {[]Group{alpha}, routerOf(t, "51820", "alpha")},
		"two local IPs on one port": {[]Group{
			group(t, "alpha", "192.0.2.10:51820", "198.51.100.1:5000/udp"),
			group(t, "beta", "192.0.2.11:51820", "198.51.100.2:5000/udp")}, nil},
		"router and a listen on two local IPs": {[]Group{alpha, group(t, "beta", "192.0.2.11:51820", "198.51.100.2:5000/udp")},
			routerOf(t, "192.0.2.10:51820", "alpha")},
		"one server IP on two wire ports": {[]Group{alpha, group(t, "beta", "51821", "198.51.100.1:6000/udp")},
			routerOf(t, "51820", "alpha")},
		"eight servers":            {nine[:8], nil},
		"two entries for a server": {[]Group{alpha, beta}, routerOf(t, "51820", "alpha", "beta", "alpha")},
	}
	for name, test := range good {
		t.Run(name, func(t *testing.T) {
			client := testClient(t, test.groups...)
			if err := client.ValidateWithRouter(test.router); err != nil {
				t.Fatalf("ValidateWithRouter: %v", err)
			}
		})
	}

	bad := map[string]struct {
		groups []Group
		router *Router
		want   string
	}{
		"bad name":       {[]Group{group(t, "Alpha", "51820", "198.51.100.1:5000/udp")}, nil, `invalid server name "Alpha"`},
		"duplicate name": {[]Group{group(t, "alpha", "51820", "198.51.100.1:5000/udp"), group(t, "alpha", "51821", "198.51.100.2:5000/udp")}, nil, `the server "alpha" twice`},
		"nine servers":   {nine, nil, "at most 8"},
		"IP and no port": {[]Group{{Name: "alpha", Listen: Listen{IP: netip.MustParseAddr("192.0.2.10")}, Paths: alpha.Paths}},
			nil, "server alpha: listen must be PORT"},
		"IPv6 listen": {[]Group{{Name: "alpha", Listen: Listen{IP: netip.MustParseAddr("2001:db8::1"), Port: 51820}, Paths: alpha.Paths}},
			nil, "must be an IPv4 address"},
		"no listen and no router": {[]Group{alpha}, nil, "server alpha needs a listen, or a router entry, or both"},
		"no listen and no entry":  {[]Group{alpha, beta}, routerOf(t, "51820", "alpha"), "server beta needs a listen, or a router entry, or both"},
		"two servers on one listen": {[]Group{group(t, "alpha", "51821", "198.51.100.1:5000/udp"), group(t, "beta", "51821", "198.51.100.2:5000/udp")}, nil,
			"server alpha listens on 51821 and server beta on 51821, but two servers cannot share a listen"},
		"any and one IP on a port": {[]Group{group(t, "alpha", "51821", "198.51.100.1:5000/udp"), group(t, "beta", "192.0.2.10:51821", "198.51.100.2:5000/udp")}, nil,
			"server alpha listens on 51821 and server beta on 192.0.2.10:51821"},
		"listen on the router listen": {[]Group{alpha, group(t, "beta", "51820", "198.51.100.2:5000/udp")}, routerOf(t, "51820", "alpha"),
			"server beta listens on 51820, which overlaps the router listen 51820"},
		"one IP under an any router": {[]Group{alpha, group(t, "beta", "192.0.2.10:51820", "198.51.100.2:5000/udp")}, routerOf(t, "51820", "alpha"),
			"overlaps the router listen"},
		"any under a one IP router": {[]Group{alpha, group(t, "beta", "51820", "198.51.100.2:5000/udp")}, routerOf(t, "192.0.2.10:51820", "alpha"),
			"overlaps the router listen 192.0.2.10:51820"},
		"same IP as the router": {[]Group{alpha, group(t, "beta", "192.0.2.10:51820", "198.51.100.2:5000/udp")}, routerOf(t, "192.0.2.10:51820", "alpha"),
			"overlaps the router listen"},
		"router without a listen": {[]Group{alpha}, &Router{Servers: []RouterEntry{{Server: "alpha", Key: testKey(1)}}}, "router: listen must be PORT"},
		"router without servers":  {[]Group{group(t, "alpha", "51821", "198.51.100.1:5000/udp")}, &Router{Listen: Listen{Port: 51820}}, "router needs at least one server"},
		"router for an unknown server": {[]Group{alpha}, routerOf(t, "51820", "alpha", "beta"),
			`router entry 2: the server "beta" does not exist`},
		"same key twice for a server": {[]Group{alpha}, &Router{Listen: Listen{Port: 51820}, Servers: []RouterEntry{{Server: "alpha", Key: testKey(1)}, {Server: "alpha", Key: testKey(1)}}},
			"router has the same key twice for server alpha"},
		"equal keys": {[]Group{alpha, beta}, &Router{Listen: Listen{Port: 51820}, Servers: []RouterEntry{{Server: "alpha", Key: testKey(1)}, {Server: "beta", Key: testKey(1)}}},
			"router entries of the servers alpha and beta have the same key"},
		"zero key": {[]Group{alpha}, &Router{Listen: Listen{Port: 51820}, Servers: []RouterEntry{{Server: "alpha"}}}, "needs a key"},
		"routed servers share a server": {[]Group{alpha, group(t, "beta", "", "198.51.100.1:6000/udp")}, routerOf(t, "51820", "alpha", "beta"),
			"servers alpha and beta both send the listen port 51820 and use the server 198.51.100.1"},
		"one port on two IPs and one server": {[]Group{
			group(t, "alpha", "192.0.2.10:51820", "198.51.100.1:5000/udp"),
			group(t, "beta", "192.0.2.11:51820", "198.51.100.1:6000/icmp")}, nil, "both send the listen port 51820 and use the server 198.51.100.1"},
		"router and a listen on one port and one server": {[]Group{alpha, group(t, "beta", "192.0.2.11:51820", "198.51.100.1:6000/udp")},
			routerOf(t, "192.0.2.10:51820", "alpha"), "servers alpha and beta both send the listen port 51820"},
		"one server port in two servers": {[]Group{group(t, "alpha", "51821", "198.51.100.1:5000/udp"), group(t, "beta", "51822", "198.51.100.1:5000/icmp")}, nil,
			"are in the servers alpha and beta, but an address and port can serve one of them"},
	}
	for name, test := range bad {
		t.Run(name, func(t *testing.T) {
			client := testClient(t, test.groups...)
			err := client.ValidateWithRouter(test.router)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateWithRouter error = %v, want one with %q", err, test.want)
			}
		})
	}
}

// TestLoadRejectsSharedServerOnEveryPath checks that the server rule of one
// wire listen port covers every ingress and egress path, bridges included.
func TestLoadRejectsSharedServerOnEveryPath(t *testing.T) {
	t.Parallel()

	const head = `
client:
  advertise: 192.0.2.10
  servers:
    - server: alpha
      routes: [198.51.100.1:5000/udp]
    - server: beta
`
	router := fmt.Sprintf("router:\n  listen: 51820\n  servers:\n    - server: alpha\n      key: %s\n    - server: beta\n      key: %s\n", testKey(1), testKey(2))
	tests := map[string]string{
		"ingress route": `
      routes: [198.51.100.1:6000/icmp]
`,
		"egress route": `
      ingress:
        routes: [198.51.100.2:5000/udp]
      egress:
        routes: [198.51.100.1:7000/udp]
`,
		"named server of an egress bridge route": `
      ingress:
        routes: [198.51.100.2:5000/udp]
      egress:
        routes: [198.51.100.1:7000/udp via 203.0.113.9 bridge 198.51.100.50]
`,
		"ingress bridge": `
      ingress:
        routes: [198.51.100.2:5000/udp]
        bridges: [198.51.100.1:9000/udp]
      egress:
        routes: [198.51.100.2:7000/udp]
`,
		"egress bridge entry": `
      ingress:
        routes: [198.51.100.2:5000/udp]
      egress:
        bridges: [198.51.100.1:9000/udp]
`,
	}
	for name, beta := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeFile(t, head+strings.TrimPrefix(beta, "\n")+router))
			const want = "servers alpha and beta both send the listen port 51820 and use the server 198.51.100.1"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("Load error = %v, want one with %q", err, want)
			}
		})
	}

	// Other servers on every path are fine.
	app, err := Load(writeFile(t, head+`      ingress:
        routes: [198.51.100.2:5000/udp]
        bridges: [198.51.100.3:9000/udp]
      egress:
        routes: [198.51.100.4:7000/udp via 203.0.113.9 bridge 198.51.100.5]
        bridges: [198.51.100.6:9000/udp]
`+router))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if servers := app.Client.Groups[1].serverIPs(); len(servers) != 5 {
		t.Fatalf("server IPs = %v", servers)
	}
}
