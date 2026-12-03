package config

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/xshecan/mup/protocol"
)

func TestParsePathRoundTrip(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"198.51.100.1:5000/udp", "198.51.100.2%eth1:5000/icmp", "198.51.100.1:9000-9099/udp",
		"198.51.100.1:9000-9001/icmp via 198.18.5.0/28 per-peer",
	} {
		path, err := ParsePath(raw)
		if err != nil {
			t.Fatalf("ParsePath(%q): %v", raw, err)
		}
		if got := path.String(); got != raw {
			t.Fatalf("ParsePath(%q).String() = %q", raw, got)
		}
	}
	path, _ := ParsePath("198.51.100.2%eth1:5000/icmp")
	want := Path{Server: netip.MustParseAddr("198.51.100.2"), ServerPort: 5000, Transport: protocol.TransportICMP, Interface: "eth1"}
	if path != want {
		t.Fatalf("path = %#v, want %#v", path, want)
	}
}

func TestParsePathRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"", "198.51.100.1:5000", "198.51.100.1:5000/tcp", "198.51.100.1:0/udp",
		"0.0.0.0:5000/udp", "2001:db8::1:5000/udp", "198.51.100.1%:5000/udp", "host:5000/udp",
		"198.51.100.1:9099-9000/udp", "198.51.100.1:0-10/udp", "198.51.100.1:9000-/udp",
		"198.51.100.1:-9000/udp", "198.51.100.1:9000-x/udp", "198.51.100.1:9000-70000/udp",
	} {
		if _, err := ParsePath(raw); err == nil {
			t.Fatalf("ParsePath(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestParsePathPortRange(t *testing.T) {
	t.Parallel()

	path, err := ParsePath("198.51.100.1:9000-9099/udp")
	if err != nil {
		t.Fatalf("ParsePath: %v", err)
	}
	if path.ServerPort != 9000 || path.LastPort != 9099 || !path.HasPortRange() {
		t.Fatalf("path = %#v, want ports 9000-9099", path)
	}
	if got := path.Ports(); got != (PortRange{First: 9000, Last: 9099}) {
		t.Fatalf("Ports = %v", got)
	}
	moved := path.AtPort(9042)
	if moved.ServerPort != 9042 || moved.HasPortRange() || moved.String() != "198.51.100.1:9042/udp" {
		t.Fatalf("AtPort(9042) = %#v", moved)
	}
	single, err := ParsePath("198.51.100.1:9000-9000/udp")
	if err != nil {
		t.Fatalf("ParsePath of a range of one port: %v", err)
	}
	if single.HasPortRange() || single.String() != "198.51.100.1:9000/udp" {
		t.Fatalf("a range of one port = %#v, want a single port", single)
	}
}

func TestParseMode(t *testing.T) {
	t.Parallel()

	for _, mode := range []Mode{ModeFailover, ModeBalancer, ModeRepeater} {
		parsed, err := ParseMode(mode.String())
		if err != nil || parsed != mode {
			t.Fatalf("ParseMode(%q) = %v, %v", mode, parsed, err)
		}
	}
	if _, err := ParseMode("sideways"); err == nil {
		t.Fatal("ParseMode(sideways) unexpectedly succeeded")
	}
}

func testClient(t *testing.T, groups ...Group) Client {
	t.Helper()
	return Client{AdvertisedIP: netip.MustParseAddr("192.0.2.10"), Groups: groups}
}

func testPaths(t *testing.T, raw ...string) []Path {
	t.Helper()
	paths := make([]Path, 0, len(raw))
	for _, value := range raw {
		path, err := ParsePath(value)
		if err != nil {
			t.Fatalf("ParsePath(%q): %v", value, err)
		}
		paths = append(paths, path)
	}
	return paths
}

func TestClientValidateAcceptsGroupsOfDifferentServers(t *testing.T) {
	t.Parallel()

	client := testClient(t,
		// One server can have a UDP path and an ICMP path in one group, and the
		// servers of a group can use different ports.
		Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: testPaths(t, "198.51.100.1:5000/udp", "198.51.100.1:5000/icmp", "198.51.100.2:5001/udp")},
		// One address with another port is another server behind port forwarding.
		Group{Name: "n51821", Listen: Listen{Port: 51821}, Paths: testPaths(t, "198.51.100.1:6000/udp", "203.0.113.1:6000/icmp")},
	)
	if err := client.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestClientValidateAcceptsPortRangesThatDoNotOverlap(t *testing.T) {
	t.Parallel()

	client := testClient(t,
		Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: testPaths(t,
			"198.51.100.1:9000-9499/udp via 198.18.5.0/28",
			"198.51.100.1:9500-9999/udp via 198.18.11.48/28",
			"198.51.100.1:9000-9999/icmp")},
		Group{Name: "n51821", Listen: Listen{Port: 51821}, Paths: testPaths(t, "198.51.100.1:10000-10099/udp")},
	)
	if err := client.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestClientValidateRejectsInvalidGroups(t *testing.T) {
	t.Parallel()

	one := testPaths(t, "198.51.100.1:5000/udp")
	nine := testPaths(t, "198.51.100.1:5000/udp", "198.51.100.2:5000/udp", "198.51.100.3:5000/udp",
		"198.51.100.4:5000/udp", "198.51.100.5:5000/udp")
	more := testPaths(t, "203.0.113.1:5000/udp", "203.0.113.2:5000/udp", "203.0.113.3:5000/udp", "203.0.113.4:5000/udp")
	tests := map[string]Client{
		"no advertised IP": {Groups: []Group{{Name: "n51820", Listen: Listen{Port: 51820}, Paths: one}}},
		"no groups":        testClient(t),
		"zero listen port": testClient(t, Group{Paths: one}),
		"bad return IP":    testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: []Path{{Server: netip.MustParseAddr("198.51.100.1"), ServerPort: 5000, ReturnIP: netip.MustParseAddr("0.0.0.0")}}}),
		"same route twice": testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: append(testPaths(t, "198.51.100.1:5000/udp via 192.0.2.77"), one...)}),
		"bad mode":         testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}, Mode: ModeRepeater + 1, Paths: one}),
		"no paths":         testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}}),
		"duplicate group port": testClient(t,
			Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: one},
			Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: more[:1]}),
		"duplicate path": testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: append(testPaths(t, "198.51.100.1:5000/udp"), one...)}),
		"server in two groups": testClient(t,
			Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: testPaths(t, "198.51.100.1:5000/udp")},
			Group{Name: "n51821", Listen: Listen{Port: 51821}, Paths: testPaths(t, "198.51.100.1:5000/icmp")}),
		"overlapping port ranges": testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: testPaths(t,
			"198.51.100.1:9000-9499/udp", "198.51.100.1:9499/udp via 192.0.2.77")}),
		"port range in two groups": testClient(t,
			Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: testPaths(t, "198.51.100.1:9000-9499/udp")},
			Group{Name: "n51821", Listen: Listen{Port: 51821}, Paths: testPaths(t, "198.51.100.1:9400/icmp")}),
		"bad last port": testClient(t, Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: []Path{{Server: netip.MustParseAddr("198.51.100.1"), ServerPort: 5000, LastPort: 5000}}}),
		"nine paths in all": testClient(t,
			Group{Name: "n51820", Listen: Listen{Port: 51820}, Paths: nine},
			Group{Name: "n51821", Listen: Listen{Port: 51821}, Paths: more}),
	}
	for name, client := range tests {
		t.Run(name, func(t *testing.T) {
			if err := client.Validate(); err == nil {
				t.Fatal("Validate unexpectedly succeeded")
			}
		})
	}
}

func TestParsePortRange(t *testing.T) {
	t.Parallel()

	valid := map[string]PortRange{
		"9000":      SinglePort(9000),
		"5000-6000": {First: 5000, Last: 6000},
		"7000-7000": SinglePort(7000),
	}
	for raw, want := range valid {
		got, err := ParsePortRange(raw)
		if err != nil || got != want || got.String() != strings.TrimSuffix(raw, "-7000") {
			t.Fatalf("ParsePortRange(%q) = %v, %v, want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{"", "0", "6000-5000", "5000-", "-6000", "70000", "a-b"} {
		if _, err := ParsePortRange(raw); err == nil {
			t.Fatalf("ParsePortRange(%q) unexpectedly succeeded", raw)
		}
	}
	if got := (PortRange{First: 5000, Last: 6000}); !got.Contains(5000) || !got.Contains(6000) || got.Contains(6001) || got.Len() != 1001 {
		t.Fatalf("range methods of %v", got)
	}
	server := Server{Port: PortRange{First: 1, Last: MaxServerPorts + 1}, Target: netip.MustParseAddrPort("198.51.100.7:51820")}
	if err := server.Validate(); err == nil {
		t.Fatal("a range larger than MaxServerPorts was accepted")
	}
}

func TestServerValidateTargetIngress(t *testing.T) {
	t.Parallel()

	valid := Server{Port: PortRange{First: 9000, Last: 9999}, Target: netip.MustParseAddrPort("198.18.3.6:51820"), TargetIngress: true}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid ingress delivery rejected: %v", err)
	}
	loopback := valid
	loopback.Target = netip.MustParseAddrPort("127.0.0.1:51820")
	if err := loopback.Validate(); err == nil {
		t.Fatal("ingress delivery to a loopback target was accepted")
	}
	// An injected packet to a server port would come back to the server.
	overlap := valid
	overlap.Target = netip.MustParseAddrPort("198.18.3.6:9500")
	if err := overlap.Validate(); err == nil {
		t.Fatal("ingress delivery to a target port inside the server ports was accepted")
	}
}
