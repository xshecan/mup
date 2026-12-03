package main

import (
	"strings"
	"testing"

	"github.com/xshecan/mup/api"
)

func routerBridgeStatus() api.Status {
	status := clientStatus()
	status.Client.RouterBridges = []api.RouterBridge{
		{Name: "bridge 127.0.0.1:51830", Target: "127.0.0.1:51830", Source: "127.0.0.1", RouterKeys: 2, Peers: 2},
		{Name: "bridge 198.51.100.9:51820", Target: "198.51.100.9:51820", Source: "192.0.2.10"},
	}
	return status
}

// tableRows returns the rows of the table with the header head in out, with
// single spaces between the cells.
func tableRows(out, head string) []string {
	var rows []string
	inside := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		switch {
		case line == head:
			inside = true
		case inside && line == "":
			return rows
		case inside:
			rows = append(rows, line)
		}
	}
	return rows
}

func TestStatusAndGroupsShowTheRouterBridges(t *testing.T) {
	t.Parallel()

	daemon := fakeDaemon(t, routerBridgeStatus())
	want := []string{
		"bridge 127.0.0.1:51830 127.0.0.1:51830 127.0.0.1 2 2",
		"bridge 198.51.100.9:51820 198.51.100.9:51820 192.0.2.10 - 0",
	}
	for _, command := range []string{"status", "groups"} {
		code, stdout, stderr := runCommand(t, daemon, command)
		if code != 0 {
			t.Fatalf("%s: exit code = %d, stderr = %s", command, code, stderr)
		}
		rows := tableRows(stdout, "NAME TARGET SOURCE KEYS PEERS")
		if strings.Join(rows, "|") != strings.Join(want, "|") {
			t.Fatalf("%s: router bridge rows = %q, output:\n%s", command, rows, stdout)
		}
	}
	// A client without router bridges shows no table.
	_, stdout, _ := runCommand(t, fakeDaemon(t, clientStatus()), "status")
	if strings.Contains(stdout, "NAME TARGET") || strings.Contains(strings.Join(strings.Fields(stdout), " "), "NAME TARGET SOURCE KEYS PEERS") {
		t.Fatalf("status without router bridges:\n%s", stdout)
	}
}

func TestServerFlagRefusesARouterBridge(t *testing.T) {
	t.Parallel()

	daemon := fakeDaemon(t, routerBridgeStatus())
	for _, args := range [][]string{
		{"add", "path", "198.51.100.3:5000/udp", "--server", "bridge 127.0.0.1:51830"},
		{"add", "path", "198.51.100.3:5000/udp", "--server=127.0.0.1:51830"},
		{"set", "mode", "repeater", "--server", "127.0.0.1:51830"},
	} {
		code, stdout, stderr := runCommand(t, daemon, args...)
		if code == 0 || stdout != "" || !strings.Contains(stderr, "is a router bridge, which has no paths or modes") {
			t.Fatalf("mupctl %q = %d, %q, %q, want a router bridge error", args, code, stdout, stderr)
		}
	}
}

// A server with several router keys shows their count, and a server with one
// key shows "router" alone.
func TestGroupsShowTheRouterKeyCount(t *testing.T) {
	t.Parallel()

	status := clientStatus()
	status.Client.Groups[1].RouterKeys = 3
	_, stdout, _ := runCommand(t, fakeDaemon(t, status), "groups")
	rows := tableRows(stdout, "SERVER LISTEN MODE PATHS PEERS")
	if len(rows) != 2 || !strings.HasPrefix(rows[1], "beta router (3 keys) repeater") {
		t.Fatalf("group rows = %q, output:\n%s", rows, stdout)
	}
	status.Client.Groups[1].RouterKeys = 1
	_, stdout, _ = runCommand(t, fakeDaemon(t, status), "groups")
	if rows := tableRows(stdout, "SERVER LISTEN MODE PATHS PEERS"); len(rows) != 2 || !strings.HasPrefix(rows[1], "beta router repeater") {
		t.Fatalf("group rows = %q, output:\n%s", rows, stdout)
	}
}
