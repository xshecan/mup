package ctlport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testKeys struct {
	daemonPrivate, daemonPublic Key
	clientPrivate, clientPublic Key
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	var keys testKeys
	var err error
	for _, pair := range []struct{ private, public *Key }{
		{&keys.daemonPrivate, &keys.daemonPublic},
		{&keys.clientPrivate, &keys.clientPublic},
	} {
		if *pair.private, err = GenerateKey(); err != nil {
			t.Fatal(err)
		}
		if *pair.public, err = PublicKey(*pair.private); err != nil {
			t.Fatal(err)
		}
	}
	return keys
}

// lossyConn wraps the socket of the daemon. drop decides on each reply
// datagram whether the network loses it.
type lossyConn struct {
	net.PacketConn
	mu      sync.Mutex
	drop    func(packet []byte) bool
	reads   atomic.Int64
	writes  atomic.Int64
	dropped atomic.Int64
}

func (c *lossyConn) setDrop(drop func(packet []byte) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop = drop
}

func (c *lossyConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	count, source, err := c.PacketConn.ReadFrom(buffer)
	if err == nil {
		c.reads.Add(1)
	}
	return count, source, err
}

func (c *lossyConn) WriteTo(packet []byte, destination net.Addr) (int, error) {
	c.writes.Add(1)
	c.mu.Lock()
	drop := c.drop != nil && c.drop(packet)
	c.mu.Unlock()
	if drop {
		c.dropped.Add(1)
		return len(packet), nil
	}
	return c.PacketConn.WriteTo(packet, destination)
}

// startDaemon serves handler on a loopback control port and returns its
// address and its socket.
func startDaemon(t *testing.T, keys testKeys, handler http.Handler) (string, *lossyConn) {
	t.Helper()
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn := &lossyConn{PacketConn: socket}
	server, err := NewServer(conn, keys.daemonPrivate, keys.clientPublic, handler)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = socket.Close()
	})
	return socket.LocalAddr().String(), conn
}

func newTestClient(t *testing.T, address string, private, daemon Key) *http.Client {
	t.Helper()
	transport, err := NewTransport(address, private, daemon)
	if err != nil {
		t.Fatal(err)
	}
	transport.Wait = 300 * time.Millisecond
	return &http.Client{Transport: transport}
}

func get(t *testing.T, client *http.Client, url string) (int, string, error) {
	t.Helper()
	response, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return response.StatusCode, string(body), err
}

func TestRoundTripWithASmallReply(t *testing.T) {
	t.Parallel()
	keys := newTestKeys(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"path":"`+r.URL.RequestURI()+`"}`)
	})
	address, conn := startDaemon(t, keys, handler)
	status, body, err := get(t, newTestClient(t, address, keys.clientPrivate, keys.daemonPublic), "http://mup/v1/logs?after=3&limit=2")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || body != `{"path":"/v1/logs?after=3&limit=2"}` {
		t.Fatalf("got %d %q", status, body)
	}
	if conn.writes.Load() != 1 {
		t.Fatalf("the daemon sent %d datagrams, want 1", conn.writes.Load())
	}
}

func TestRoundTripWithAReplyOfManyParts(t *testing.T) {
	t.Parallel()
	keys := newTestKeys(t)
	large := strings.Repeat("0123456789abcdef", 8000)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, large)
	})
	address, conn := startDaemon(t, keys, handler)
	status, body, err := get(t, newTestClient(t, address, keys.clientPrivate, keys.daemonPublic), "http://mup/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || body != large {
		t.Fatalf("got status %d and %d bytes, want 200 and %d bytes", status, len(body), len(large))
	}
	if conn.writes.Load() < int64(len(large)/MaxPartPlaintext) {
		t.Fatalf("the daemon sent %d datagrams for %d bytes", conn.writes.Load(), len(large))
	}
}

func TestWrongKeyGetsNoReply(t *testing.T) {
	t.Parallel()
	keys := newTestKeys(t)
	address, conn := startDaemon(t, keys, http.NotFoundHandler())
	other := newTestKeys(t)
	_, _, err := get(t, newTestClient(t, address, other.clientPrivate, keys.daemonPublic), "http://mup/v1/status")
	var noAnswer *NoAnswerError
	if !errors.As(err, &noAnswer) || noAnswer.Error() != "no answer from "+address {
		t.Fatalf("err = %v, want no answer from %s", err, address)
	}
	if conn.writes.Load() != 0 {
		t.Fatalf("the daemon sent %d datagrams to a wrong key", conn.writes.Load())
	}
	if conn.reads.Load() != DefaultAttempts {
		t.Fatalf("the daemon read %d requests, want %d tries", conn.reads.Load(), DefaultAttempts)
	}
}

func TestLostPartRepeatsTheCommand(t *testing.T) {
	t.Parallel()
	keys := newTestKeys(t)
	var runs atomic.Int64
	large := strings.Repeat("x", 5*MaxPartPlaintext)
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		runs.Add(1)
		_, _ = io.WriteString(w, large)
	})
	address, conn := startDaemon(t, keys, handler)
	lost := false
	conn.setDrop(func(packet []byte) bool {
		_, number, _, _ := replyHeader(packet)
		if number == 2 && !lost {
			lost = true
			return true
		}
		return false
	})
	_, body, err := get(t, newTestClient(t, address, keys.clientPrivate, keys.daemonPublic), "http://mup/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	if body != large {
		t.Fatalf("got %d bytes, want %d", len(body), len(large))
	}
	if conn.reads.Load() != 2 || conn.dropped.Load() != 1 {
		t.Fatalf("the daemon read %d requests and lost %d parts, want 2 and 1", conn.reads.Load(), conn.dropped.Load())
	}
	if runs.Load() != 1 {
		t.Fatalf("the handler ran %d times, want 1", runs.Load())
	}
}

func TestRepeatedPostRunsOnce(t *testing.T) {
	t.Parallel()
	keys := newTestKeys(t)
	var posts atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		posts.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(body)
	})
	address, conn := startDaemon(t, keys, handler)
	// The network loses every reply of the first two tries.
	conn.setDrop(func([]byte) bool { return conn.reads.Load() < 3 })
	client := newTestClient(t, address, keys.clientPrivate, keys.daemonPublic)
	response, err := client.Post("http://mup/v1/paths", "application/json", strings.NewReader(`{"path":"203.0.113.5:5000/udp"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusCreated || string(body) != `{"path":"203.0.113.5:5000/udp"}` {
		t.Fatalf("got %d %q", response.StatusCode, body)
	}
	if posts.Load() != 1 || conn.reads.Load() != 3 {
		t.Fatalf("the POST ran %d times in %d tries, want 1 in 3", posts.Load(), conn.reads.Load())
	}
}

// recordingConn records the datagrams that a server sends.
type recordingConn struct {
	net.PacketConn
	sent [][]byte
}

func (c *recordingConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	c.sent = append(c.sent, bytes.Clone(packet))
	return len(packet), nil
}

type fixedClock struct{ now time.Time }

func (c *fixedClock) Now() time.Time { return c.now }

func newRecordingServer(t *testing.T, keys testKeys) (*Server, *recordingConn, *fixedClock, clientKeys) {
	t.Helper()
	conn := &recordingConn{}
	server, err := NewServer(conn, keys.daemonPrivate, keys.clientPublic, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	if err != nil {
		t.Fatal(err)
	}
	clock := &fixedClock{now: time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)}
	server.now = clock.Now
	client, err := newClientKeys(keys.clientPrivate, keys.daemonPublic)
	if err != nil {
		t.Fatal(err)
	}
	return server, conn, clock, client
}

var testSource = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 40000}

func sealTestRequest(t *testing.T, client clientKeys, sent time.Time, id byte) []byte {
	t.Helper()
	packet, _, err := client.sealRequest(sent, requestID{id}, []byte("GET /v1/status HTTP/1.1\r\nHost: mup\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestReplayedPacketGetsNoReply(t *testing.T) {
	t.Parallel()
	server, conn, clock, client := newRecordingServer(t, newTestKeys(t))
	packet := sealTestRequest(t, client, clock.now, 1)
	server.handle(context.Background(), packet, testSource, nil)
	server.handle(context.Background(), packet, testSource, nil)
	if len(conn.sent) != 1 {
		t.Fatalf("the daemon sent %d datagrams, want 1 for the first packet only", len(conn.sent))
	}
	// A new try of the same request ID gets the kept reply.
	server.handle(context.Background(), sealTestRequest(t, client, clock.now, 1), testSource, nil)
	if len(conn.sent) != 2 {
		t.Fatalf("the daemon sent %d datagrams, want the kept reply again", len(conn.sent))
	}
}

func TestOldSendTimeGetsNoReply(t *testing.T) {
	t.Parallel()
	server, conn, clock, client := newRecordingServer(t, newTestKeys(t))
	server.handle(context.Background(), sealTestRequest(t, client, clock.now.Add(-31*time.Second), 1), testSource, nil)
	server.handle(context.Background(), sealTestRequest(t, client, clock.now.Add(31*time.Second), 2), testSource, nil)
	if len(conn.sent) != 0 {
		t.Fatalf("the daemon sent %d datagrams to requests outside the clock window", len(conn.sent))
	}
	server.handle(context.Background(), sealTestRequest(t, client, clock.now.Add(-29*time.Second), 3), testSource, nil)
	if len(conn.sent) != 1 {
		t.Fatalf("the daemon sent %d datagrams to a request inside the clock window, want 1", len(conn.sent))
	}
}

func TestRateLimitDropsThePacketsOverFiftyInOneSecond(t *testing.T) {
	t.Parallel()
	server, conn, clock, client := newRecordingServer(t, newTestKeys(t))
	for index := range 60 {
		server.handle(context.Background(), sealTestRequest(t, client, clock.now, byte(index)), testSource, nil)
	}
	if len(conn.sent) != RateLimit {
		t.Fatalf("the daemon answered %d of 60 packets in one instant, want %d", len(conn.sent), RateLimit)
	}
	// Invalid packets also take tokens.
	clock.now = clock.now.Add(100 * time.Millisecond)
	for range 5 {
		server.handle(context.Background(), []byte{typeRequest, 1, 2, 3}, testSource, nil)
	}
	server.handle(context.Background(), sealTestRequest(t, client, clock.now, 200), testSource, nil)
	if len(conn.sent) != RateLimit {
		t.Fatalf("the daemon answered a packet after the tokens of 0.1 s went to invalid packets")
	}
	clock.now = clock.now.Add(time.Second)
	server.handle(context.Background(), sealTestRequest(t, client, clock.now, 201), testSource, nil)
	if len(conn.sent) != RateLimit+1 {
		t.Fatalf("the daemon answered %d packets, want %d after one second", len(conn.sent), RateLimit+1)
	}
}

func TestKeptRepliesExpire(t *testing.T) {
	t.Parallel()
	server, _, clock, client := newRecordingServer(t, newTestKeys(t))
	server.handle(context.Background(), sealTestRequest(t, client, clock.now, 1), testSource, nil)
	if len(server.kept) != 1 || len(server.seen) != 1 {
		t.Fatalf("kept %d replies and %d keys, want 1 and 1", len(server.kept), len(server.seen))
	}
	clock.now = clock.now.Add(KeepTime + 2*time.Second)
	server.handle(context.Background(), sealTestRequest(t, client, clock.now, 2), testSource, nil)
	if _, ok := server.kept[requestID{1}]; ok || len(server.seen) != 1 {
		t.Fatalf("an old reply or key stayed: %d replies, %d keys", len(server.kept), len(server.seen))
	}
}

func TestParseKey(t *testing.T) {
	t.Parallel()
	private, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseKey(" " + private.String() + "\n")
	if err != nil || parsed != private {
		t.Fatalf("ParseKey(%s) = %v, %v", private, parsed, err)
	}
	for _, raw := range []string{"", "abc", "AAAA", strings.Repeat("A", 43) + "=x"} {
		if _, err := ParseKey(raw); err == nil || !strings.Contains(err.Error(), "wg genkey") {
			t.Fatalf("ParseKey(%q) err = %v, want a hint with wg genkey", raw, err)
		}
	}
	if err := CheckPair(private, Key{}); err == nil {
		t.Fatal("CheckPair accepted a public key of zeros")
	}
	// A point of a small order gives a shared value of zeros.
	smallOrder := Key{1}
	if err := CheckPair(private, smallOrder); err == nil {
		t.Fatal("CheckPair accepted a public key of a small order")
	}
}

func TestAFloodFromOneSourceLeavesOtherSourcesTheirLimit(t *testing.T) {
	t.Parallel()
	server, conn, clock, client := newRecordingServer(t, newTestKeys(t))
	flood := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 50000}
	for range 200 {
		server.handle(context.Background(), []byte{typeRequest, 1, 2, 3}, flood, nil)
	}
	server.handle(context.Background(), sealTestRequest(t, client, clock.now, 1), testSource, nil)
	if len(conn.sent) != 1 {
		t.Fatalf("the daemon sent %d datagrams after a flood from another source, want 1", len(conn.sent))
	}
}

// TestAReplyLeavesFromTheAddressOfTheRequest sends a request to 127.0.0.2 on
// a socket of all addresses. The route back to the client picks 127.0.0.1,
// and the client drops a reply from that address.
func TestAReplyLeavesFromTheAddressOfTheRequest(t *testing.T) {
	t.Parallel()
	probe, err := net.ListenPacket("udp4", "127.0.0.2:0")
	if err != nil {
		t.Skipf("127.0.0.2 is not a local address here: %v", err)
	}
	_ = probe.Close()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	keys := newTestKeys(t)
	server, err := NewServer(socket, keys.daemonPrivate, keys.clientPublic, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	if err != nil {
		t.Fatal(err)
	}
	if server.local == nil {
		t.Fatal("the server cannot read the destination address of a request")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = socket.Close()
	})
	address := net.JoinHostPort("127.0.0.2", strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port))
	status, body, err := get(t, newTestClient(t, address, keys.clientPrivate, keys.daemonPublic), "http://mup/v1/status")
	if err != nil {
		t.Fatalf("no reply from %s: %v", address, err)
	}
	if status != http.StatusOK || body != "ok" {
		t.Fatalf("got %d %q", status, body)
	}
}
