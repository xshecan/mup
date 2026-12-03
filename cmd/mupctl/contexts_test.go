package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gopkg.in/yaml.v2"

	"github.com/xshecan/mup/api"
	"github.com/xshecan/mup/ctlport"
)

func fileEnvironment(values map[string]string) environment {
	env := testEnvironment()
	env.getenv = func(name string) string { return values[name] }
	return env
}

func runWithEnvironment(t *testing.T, env environment, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr, env, nil)
	return code, stdout.String(), stderr.String()
}

func newKeyPair(t *testing.T) (ctlport.Key, ctlport.Key) {
	t.Helper()
	private, err := ctlport.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err := ctlport.PublicKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func TestContextFilePath(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		values map[string]string
		want   string
	}{
		{map[string]string{"MUPCTL_CONFIG": "/srv/mupctl.yaml", "XDG_CONFIG_HOME": "/xdg", "HOME": "/home/alpha"}, "/srv/mupctl.yaml"},
		{map[string]string{"XDG_CONFIG_HOME": "/xdg", "HOME": "/home/alpha"}, "/xdg/mup/config.yaml"},
		{map[string]string{"HOME": "/home/alpha"}, "/home/alpha/.config/mup/config.yaml"},
	} {
		path, err := contextFilePath(fileEnvironment(test.values))
		if err != nil || path != test.want {
			t.Fatalf("contextFilePath(%v) = %q, %v, want %q", test.values, path, err, test.want)
		}
	}
	if _, err := contextFilePath(fileEnvironment(nil)); err == nil {
		t.Fatal("contextFilePath without HOME did not fail")
	}
}

func TestContextCommands(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := fileEnvironment(map[string]string{"HOME": home})
	path := filepath.Join(home, ".config", "mup", "config.yaml")
	_, alphaKey := newKeyPair(t)
	_, betaKey := newKeyPair(t)

	code, stdout, stderr := runWithEnvironment(t, env, "context", "add", "alpha", "--address", "198.51.100.10:9500", "--public-key", alphaKey.String())
	if code != 1 || !strings.Contains(stderr, "no private_key: add one from wg genkey first") {
		t.Fatalf("context add without a private key = %d, %q, %q, want an error", code, stdout, stderr)
	}
	writePrivateKey(t, path)
	code, stdout, stderr = runWithEnvironment(t, env, "context", "add", "alpha", "--address", "198.51.100.10:9500", "--public-key", alphaKey.String())
	if code != 0 || !strings.Contains(stdout, "context alpha added") {
		t.Fatalf("context add alpha = %d, %q, %q", code, stdout, stderr)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stat %s = %v, %v, want mode 0600", path, info, err)
	}
	code, stdout, stderr = runWithEnvironment(t, env, "context", "add", "beta", "--address=beta.example.net:9500", "--public-key="+betaKey.String())
	if code != 0 {
		t.Fatalf("context add beta = %d, %q, %q", code, stdout, stderr)
	}
	for _, args := range [][]string{
		{"context", "add", "alpha", "--address", "198.51.100.11:9500", "--public-key", betaKey.String()},
		{"context", "add", "gamma", "--address", "[2001:db8::1]:9500", "--public-key", betaKey.String()},
		{"context", "add", "gamma", "--address", "198.51.100.11", "--public-key", betaKey.String()},
		{"context", "add", "gamma", "--address", "198.51.100.11:9500", "--public-key", "short"},
		{"context", "add", "gamma", "--address", "198.51.100.11:9500"},
		{"context", "use", "gamma"},
		{"context", "remove", "gamma"},
	} {
		if code, _, stderr := runWithEnvironment(t, env, args...); code != 1 || stderr == "" {
			t.Fatalf("mupctl %q = %d, %q, want an error", args, code, stderr)
		}
	}

	code, stdout, _ = runWithEnvironment(t, env, "context", "list")
	want := "CURRENT   NAME    ADDRESS\n*         alpha   198.51.100.10:9500\n          beta    beta.example.net:9500\n"
	if code != 0 || stdout != want {
		t.Fatalf("context list = %d\n%s\nwant\n%s", code, stdout, want)
	}
	if code, stdout, _ = runWithEnvironment(t, env, "context", "use", "beta"); code != 0 || stdout != "current context: beta\n" {
		t.Fatalf("context use beta = %d, %q", code, stdout)
	}
	code, stdout, _ = runWithEnvironment(t, env, "context", "show")
	data, _ := os.ReadFile(path)
	var file contextFile
	_ = yaml.Unmarshal(data, &file)
	if code != 0 || !strings.Contains(stdout, "beta.example.net:9500") || !strings.Contains(stdout, betaKey.String()) ||
		strings.Contains(stdout, file.PrivateKey) || file.PrivateKey == "" {
		t.Fatalf("context show = %d, %q, want beta without the private key", code, stdout)
	}
	if code, stdout, _ = runWithEnvironment(t, env, "context", "remove", "beta"); code != 0 || stdout != "context beta removed\n" {
		t.Fatalf("context remove beta = %d, %q", code, stdout)
	}
	if code, _, stderr := runWithEnvironment(t, env, "context", "show"); code != 1 || !strings.Contains(stderr, "no current context") {
		t.Fatalf("context show after the removal = %d, %q", code, stderr)
	}
	info, err = os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("stat %s after the changes = %v, %v, want mode 0600", path, info, err)
	}
}

func TestFileThatOtherUsersCanOpenIsRefused(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("current: alpha\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	env := fileEnvironment(map[string]string{"MUPCTL_CONFIG": path})
	for _, args := range [][]string{{"status"}, {"context", "list"}} {
		code, _, stderr := runWithEnvironment(t, env, args...)
		if code != 1 || !strings.Contains(stderr, "chmod 600 "+path) {
			t.Fatalf("mupctl %q = %d, %q, want the chmod command", args, code, stderr)
		}
	}
	// hash-key needs no daemon and no file.
	_, public := newKeyPair(t)
	if code, _, stderr := runWithEnvironment(t, env, "hash-key", public.String()); code != 0 {
		t.Fatalf("hash-key = %d, %q", code, stderr)
	}
}

func TestWithoutTheFileMupctlUsesTheSocket(t *testing.T) {
	t.Parallel()

	env := fileEnvironment(map[string]string{"HOME": t.TempDir()})
	code, _, stderr := runWithEnvironment(t, env, "status")
	if code != 1 || !strings.Contains(stderr, "no daemon socket at /run/mup/client.sock") {
		t.Fatalf("status without the file = %d, %q, want the socket search", code, stderr)
	}
	code, _, stderr = runWithEnvironment(t, env, "--context", "alpha", "status")
	if code != 1 || !strings.Contains(stderr, "no context alpha") {
		t.Fatalf("--context without the file = %d, %q", code, stderr)
	}
}

func TestSocketFlagPicksTheSocketOverTheCurrentContext(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	env := fileEnvironment(map[string]string{"HOME": home})
	_, public := newKeyPair(t)
	writePrivateKey(t, filepath.Join(home, ".config", "mup", "config.yaml"))
	if code, _, stderr := runWithEnvironment(t, env, "context", "add", "alpha", "--address", "127.0.0.1:9", "--public-key", public.String()); code != 0 {
		t.Fatalf("context add = %d, %q", code, stderr)
	}
	socket := "/nonexistent/mup.sock"
	code, _, stderr := runWithEnvironment(t, env, "--socket", socket, "status")
	if code != 1 || !strings.Contains(stderr, "no daemon answers on "+socket) {
		t.Fatalf("status with --socket = %d, %q, want the socket", code, stderr)
	}
	if code, _, stderr := runWithEnvironment(t, env, "--socket", socket, "--context", "alpha", "status"); code != 1 || !strings.Contains(stderr, "not both") {
		t.Fatalf("--socket with --context = %d, %q", code, stderr)
	}
}

// testLogs is the log buffer of a test daemon.
type testLogs struct {
	mu    sync.Mutex
	lines []string
}

func (l *testLogs) add(line string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
}

func (l *testLogs) serve(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list := api.LogList{Entries: []api.LogEntry{}, Last: uint64(len(l.lines))}
	for index := int(after); index < len(l.lines) && len(list.Entries) < min(limit, 2); index++ {
		list.Entries = append(list.Entries, api.LogEntry{Seq: uint64(index + 1), Line: l.lines[index]})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(list)
}

// startControlDaemon serves a fake daemon on a loopback control port, and
// writes a context file with the context alpha for it. alpha is not the
// current context.
func startControlDaemon(t *testing.T, logs *testLogs) environment {
	t.Helper()
	daemonPrivate, daemonPublic := newKeyPair(t)
	mupctlPrivate, mupctlPublic := newKeyPair(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(api.Status{Role: api.RoleBridge, StartedAt: testNow, Bridge: &api.BridgeStatus{Server: "203.0.113.5", Port: 9000}})
	})
	mux.HandleFunc("GET /v1/logs", logs.serve)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := ctlport.NewServer(socket, daemonPrivate, mupctlPublic, mux)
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
	path := filepath.Join(t.TempDir(), "config.yaml")
	file := contextFile{
		PrivateKey: mupctlPrivate.String(),
		Contexts:   []daemonContext{{Name: "alpha", Address: socket.LocalAddr().String(), PublicKey: daemonPublic.String()}},
	}
	if err := saveContextFile(path, file); err != nil {
		t.Fatal(err)
	}
	return fileEnvironment(map[string]string{"MUPCTL_CONFIG": path})
}

func TestContextFlagSendsTheCommandToTheControlPort(t *testing.T) {
	t.Parallel()

	env := startControlDaemon(t, &testLogs{})
	code, stdout, stderr := runWithEnvironment(t, env, "--context", "alpha", "status")
	if code != 0 || !strings.Contains(stdout, "Role:") || !strings.Contains(stdout, "bridge") {
		t.Fatalf("status over the control port = %d, %q, %q", code, stdout, stderr)
	}
	// alpha is not the current context, so a plain command uses the socket.
	if code, _, stderr := runWithEnvironment(t, env, "status"); code != 1 || !strings.Contains(stderr, "no daemon socket") {
		t.Fatalf("status without --context = %d, %q", code, stderr)
	}
	if code, _, stderr := runWithEnvironment(t, env, "--context", "beta", "status"); code != 1 || !strings.Contains(stderr, "no context beta") {
		t.Fatalf("status with an unknown context = %d, %q", code, stderr)
	}
}

func TestLogsOverTheControlPort(t *testing.T) {
	t.Parallel()

	logs := &testLogs{}
	for index := range 5 {
		logs.add(fmt.Sprintf("line %d", index+1))
	}
	env := startControlDaemon(t, logs)
	code, stdout, stderr := runWithEnvironment(t, env, "--context", "alpha", "logs")
	if code != 0 || stdout != "line 1\nline 2\nline 3\nline 4\nline 5\n" {
		t.Fatalf("logs = %d, %q, %q", code, stdout, stderr)
	}
	code, stdout, stderr = runWithEnvironment(t, env, "--context", "alpha", "logs", "--tail", "2")
	if code != 0 || stdout != "line 4\nline 5\n" {
		t.Fatalf("logs --tail 2 = %d, %q, %q", code, stdout, stderr)
	}
	if code, _, stderr := runWithEnvironment(t, env, "--context", "alpha", "status", "--tail", "2"); code != 2 || !strings.Contains(stderr, "only with logs") {
		t.Fatalf("status --tail 2 = %d, %q", code, stderr)
	}
}

// lockedBuffer is a buffer that two goroutines can use.
type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buffer.String()
}

func TestLogsFollowPrintsNewLines(t *testing.T) {
	t.Parallel()

	logs := &testLogs{}
	logs.add("line 1")
	logs.add("line 2")
	env := startControlDaemon(t, logs)
	ctx, cancel := context.WithCancel(context.Background())
	var stdout, stderr lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--context", "alpha", "logs", "--tail", "1", "-f"}, &stdout, &stderr, env, nil)
	}()
	waitFor := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for stdout.String() != want {
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("logs -f printed %q, want %q (stderr %q)", stdout.String(), want, stderr.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor("line 2\n")
	logs.add("line 3")
	logs.add("line 4")
	logs.add("line 5")
	waitFor("line 2\nline 3\nline 4\nline 5\n")
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("logs -f = %d, stderr %q", code, stderr.String())
	}
}

func TestNoAnswerSaysOnlyThat(t *testing.T) {
	t.Parallel()

	err := explain(&url.Error{Op: "Get", URL: "http://mup/v1/status", Err: &ctlport.NoAnswerError{Address: "198.51.100.10:9500"}}, "")
	if err.Error() != "no answer from 198.51.100.10:9500" {
		t.Fatalf("explain = %q", err)
	}
}

// writePrivateKey writes a context file that holds only a private key, as
// the operator does with the output of wg genkey.
func writePrivateKey(t *testing.T, path string) {
	t.Helper()
	private, _ := newKeyPair(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("private_key: "+private.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}
