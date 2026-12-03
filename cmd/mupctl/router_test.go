package main

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/xshecan/mup/api"
	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/protocol"
	"github.com/xshecan/mup/router"
)

func TestHashKeyPrintsTheRouterKey(t *testing.T) {
	t.Parallel()

	var public [32]byte
	for index := range public {
		public[index] = byte(index * 7)
	}
	encoded := base64.StdEncoding.EncodeToString(public[:])
	want := "h1:" + base64.StdEncoding.EncodeToString(func() []byte { key := router.Mac1Key(public); return key[:] }())
	// The command needs no daemon, so a nil daemon and no socket must work.
	var stdout, stderr strings.Builder
	code := run(t.Context(), []string{"hash-key", encoded}, &stdout, &stderr, testEnvironment(), nil)
	if code != 0 || stdout.String() != want+"\n" || stderr.Len() != 0 {
		t.Fatalf("hash-key = %d, %q, %q, want %q", code, stdout.String(), stderr.String(), want)
	}
	parsed, err := config.ParseRouterKey(strings.TrimSpace(stdout.String()))
	if err != nil || parsed != config.RouterKey(router.Mac1Key(public)) {
		t.Fatalf("the configuration reads the printed key as %x, %v", parsed, err)
	}
}

func TestHashKeyRejectsABadKey(t *testing.T) {
	t.Parallel()

	short := base64.StdEncoding.EncodeToString(make([]byte, 31))
	for _, key := range []string{"not-base64!", short, "h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		var stdout, stderr strings.Builder
		code := run(t.Context(), []string{"hash-key", key}, &stdout, &stderr, testEnvironment(), nil)
		if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "invalid WireGuard public key") {
			t.Fatalf("hash-key %q = %d, %q, %q, want an invalid key error", key, code, stdout.String(), stderr.String())
		}
	}
	for _, args := range [][]string{{"hash-key"}, {"hash-key", "a", "b"}} {
		var stdout, stderr strings.Builder
		if code := run(t.Context(), args, &stdout, &stderr, testEnvironment(), nil); code != 2 {
			t.Fatalf("mupctl %q = %d, want a usage error", args, code)
		}
	}
}

func TestPeersShowTheirServer(t *testing.T) {
	t.Parallel()

	var out strings.Builder
	printPeers(&out, []api.Peer{
		{Token: 1, Server: "alpha", Address: "203.0.113.8:41000", Local: "192.0.2.10:51900"},
		{Token: 2, Server: "beta", Key: "one", Address: "203.0.113.9:41000", Local: "192.0.2.10:51900"},
	})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 || strings.Join(strings.Fields(lines[0]), " ") != "TOKEN SERVER KEY PEER LOCAL INTERFACE IDLE" {
		t.Fatalf("peers output:\n%s", out.String())
	}
	if got := strings.Join(strings.Fields(lines[2]), " "); got != "2 beta one 203.0.113.9:41000 192.0.2.10:51900 - 0s" {
		t.Fatalf("row 2 = %q", got)
	}
}

func TestDropsShowTheRouterReasons(t *testing.T) {
	t.Parallel()

	status := clientStatus()
	status.Drops = append(status.Drops,
		api.Drop{Reason: uint32(protocol.DropRouterNoMatch), Name: protocol.DropRouterNoMatch.String(), Count: 4},
		api.Drop{Reason: uint32(protocol.DropRouterUnknown), Name: protocol.DropRouterUnknown.String()})
	daemon := fakeDaemon(t, status)
	_, stdout, _ := runCommand(t, daemon, "drops")
	if !strings.Contains(stdout, "ROUTER_NO_MATCH") || strings.Contains(stdout, "ROUTER_UNKNOWN") {
		t.Fatalf("drops output:\n%s", stdout)
	}
	_, stdout, _ = runCommand(t, daemon, "drops", "-o", "wide")
	if !strings.Contains(stdout, "ROUTER_NO_MATCH") || !strings.Contains(stdout, "ROUTER_UNKNOWN") {
		t.Fatalf("wide drops output:\n%s", stdout)
	}
}
