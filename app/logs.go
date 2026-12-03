package app

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/xshecan/mup/api"
)

const (
	// logRingSize is the number of log entries that the daemon keeps.
	logRingSize = 10000
	// maxLogPageBytes limits the text of one answer of the logs request.
	maxLogPageBytes = 256 << 10
)

// logRing keeps the newest log lines of the daemon in memory. Each line has a
// sequence number, from 1.
type logRing struct {
	mu      sync.Mutex
	entries []api.LogEntry
	next    int
	last    uint64
}

func newLogRing(size int) *logRing {
	return &logRing{entries: make([]api.LogEntry, 0, size)}
}

// Write stores one formatted line. A log.Logger calls it once for each line.
func (r *logRing) Write(data []byte) (int, error) {
	line := strings.TrimSuffix(string(data), "\n")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last++
	entry := api.LogEntry{Seq: r.last, Line: line}
	if len(r.entries) < cap(r.entries) {
		r.entries = append(r.entries, entry)
	} else {
		r.entries[r.next] = entry
		r.next = (r.next + 1) % len(r.entries)
	}
	return len(data), nil
}

// After returns at most limit entries after the sequence number after, oldest
// first.
func (r *logRing) After(after uint64, limit int) api.LogList {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := api.LogList{Entries: []api.LogEntry{}, Last: r.last}
	size := 0
	for index := range r.entries {
		entry := r.entries[(r.next+index)%len(r.entries)]
		if entry.Seq <= after {
			continue
		}
		if len(list.Entries) >= limit || (len(list.Entries) > 0 && size+len(entry.Line) > maxLogPageBytes) {
			break
		}
		size += len(entry.Line)
		list.Entries = append(list.Entries, entry)
	}
	return list
}

// daemonLogger returns the logger of the daemon. With the control port on, the
// lines go only to the ring. Without it, they go to the ring and to the
// writer of base, as before.
func daemonLogger(base *log.Logger, ring *logRing, controlPort bool) *log.Logger {
	var output io.Writer = ring
	if !controlPort {
		output = io.MultiWriter(ring, base.Writer())
	}
	return log.New(output, base.Prefix(), base.Flags())
}

// withLogs adds GET /v1/logs to the API of every role.
func withLogs(handler http.Handler, ring *logRing) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/logs", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		var after uint64
		if text := query.Get("after"); text != "" {
			value, err := strconv.ParseUint(text, 10, 64)
			if err != nil {
				writeError(w, badRequest(fmt.Errorf("after %q is not a sequence number", text)))
				return
			}
			after = value
		}
		limit := api.DefaultLogLimit
		if text := query.Get("limit"); text != "" {
			value, err := strconv.Atoi(text)
			if err != nil || value < 0 {
				writeError(w, badRequest(fmt.Errorf("limit %q is not a count", text)))
				return
			}
			limit = min(value, api.MaxLogLimit)
		}
		writeJSON(w, http.StatusOK, ring.After(after, limit))
	})
	mux.Handle("/", handler)
	return mux
}
