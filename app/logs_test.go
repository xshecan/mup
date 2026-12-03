package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"go.uber.org/fx"

	"github.com/xshecan/mup/api"
	"github.com/xshecan/mup/config"
	"github.com/xshecan/mup/ctlport"
)

func TestLogRingKeepsTheNewestEntries(t *testing.T) {
	t.Parallel()

	ring := newLogRing(3)
	logger := log.New(ring, "", 0)
	for index := 1; index <= 5; index++ {
		logger.Printf("line %d", index)
	}
	list := ring.After(0, 10)
	if list.Last != 5 || len(list.Entries) != 3 {
		t.Fatalf("list = %+v, want the entries 3 to 5", list)
	}
	for index, entry := range list.Entries {
		if want := uint64(index + 3); entry.Seq != want || entry.Line != fmt.Sprintf("line %d", want) {
			t.Fatalf("entry %d = %+v", index, entry)
		}
	}
	if list := ring.After(3, 1); len(list.Entries) != 1 || list.Entries[0].Seq != 4 {
		t.Fatalf("After(3, 1) = %+v", list)
	}
	if list := ring.After(5, 10); len(list.Entries) != 0 || list.Last != 5 {
		t.Fatalf("After(5, 10) = %+v", list)
	}
	if list := ring.After(0, 0); len(list.Entries) != 0 || list.Last != 5 {
		t.Fatalf("After(0, 0) = %+v", list)
	}
}

func TestDaemonLoggerWithTheControlPortWritesOnlyToTheRing(t *testing.T) {
	t.Parallel()

	var output bytes.Buffer
	base := log.New(&output, "mup ", 0)
	ring := newLogRing(logRingSize)
	daemonLogger(base, ring, true).Print("path 0 is healthy")
	if output.Len() != 0 {
		t.Fatalf("the output got %q with the control port on", output.String())
	}
	if list := ring.After(0, 10); len(list.Entries) != 1 || list.Entries[0].Line != "mup path 0 is healthy" {
		t.Fatalf("ring = %+v", list)
	}

	daemonLogger(base, ring, false).Print("path 1 is healthy")
	if output.String() != "mup path 1 is healthy\n" {
		t.Fatalf("the output got %q without the control port", output.String())
	}
	if list := ring.After(1, 10); len(list.Entries) != 1 || list.Entries[0].Line != "mup path 1 is healthy" {
		t.Fatalf("ring = %+v", list)
	}
}

func TestLogsRequest(t *testing.T) {
	t.Parallel()

	ring := newLogRing(logRingSize)
	logger := log.New(ring, "", 0)
	for index := range 3 {
		logger.Printf("line %d", index+1)
	}
	server := httptest.NewServer(withLogs(http.NotFoundHandler(), ring))
	defer server.Close()
	client := api.NewHTTPDaemonClient(server.URL, server.Client())
	list, err := client.Logs(context.Background(), 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if list.Last != 3 || len(list.Entries) != 2 || list.Entries[0].Line != "line 2" {
		t.Fatalf("logs = %+v", list)
	}
	for _, query := range []string{"after=x", "limit=-1"} {
		response, err := server.Client().Get(server.URL + "/v1/logs?" + query)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400", query, response.StatusCode)
		}
	}
}

func TestControlPortReplacesTheUnixSocket(t *testing.T) {
	t.Parallel()

	daemonPrivate, _ := ctlport.GenerateKey()
	daemonPublic, _ := ctlport.PublicKey(daemonPrivate)
	mupctlPrivate, _ := ctlport.GenerateKey()
	mupctlPublic, _ := ctlport.PublicKey(mupctlPrivate)

	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	_ = probe.Close()

	settings := &config.Control{
		Listen:     config.Listen{IP: netip.MustParseAddr("127.0.0.1"), Port: uint16(port)},
		PrivateKey: daemonPrivate,
		PublicKey:  mupctlPublic,
	}
	ring := newLogRing(logRingSize)
	var output bytes.Buffer
	logger := daemonLogger(log.New(&output, "", 0), ring, true)
	socket := filepath.Join(t.TempDir(), "client.sock")
	run := apiLoop(settings, socket, withLogs(http.NotFoundHandler(), ring), logger)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("loop: %v", err)
		}
	}()

	transport, err := ctlport.NewTransport(fmt.Sprintf("127.0.0.1:%d", port), mupctlPrivate, daemonPublic)
	if err != nil {
		t.Fatal(err)
	}
	transport.Wait = 200 * time.Millisecond
	client := api.NewHTTPDaemonClient("http://mup", &http.Client{Transport: transport})
	var list api.LogList
	for range 10 {
		if list, err = client.Logs(ctx, 0, 10); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("logs over the control port: %v", err)
	}
	if len(list.Entries) != 1 || list.Entries[0].Line != fmt.Sprintf("mup control: UDP port 127.0.0.1:%d", port) {
		t.Fatalf("logs = %+v", list)
	}
	if output.Len() != 0 {
		t.Fatalf("the output got %q with the control port on", output.String())
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Fatalf("stat %s: %v, want no socket", socket, err)
	}
}

func TestDaemonOptionsWithTheControlPort(t *testing.T) {
	t.Parallel()

	private, _ := ctlport.GenerateKey()
	public, _ := ctlport.PublicKey(private)
	appConfig := config.App{
		Server:  &config.Server{Port: config.SinglePort(5000), Target: netip.MustParseAddrPort("198.51.100.7:51820")},
		Control: &config.Control{Listen: config.Listen{Port: 9500}, PrivateKey: private, PublicKey: public},
	}
	var daemon *supervisor
	if err := fx.ValidateApp(fx.NopLogger, daemonOptions(appConfig, log.Default()), fx.Populate(&daemon)); err != nil {
		t.Fatalf("daemon options with the control port: %v", err)
	}
}
