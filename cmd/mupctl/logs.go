package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/xshecan/mup/api"
)

// logFollowInterval is how often logs -f asks for new lines.
const logFollowInterval = time.Second

// showLogs prints the log lines of the daemon. A tail of zero or more prints
// only the last tail lines. With follow, it asks for new lines every second
// until ctx ends.
func showLogs(ctx context.Context, s invocation, w io.Writer, tail int, follow bool) error {
	var after uint64
	if tail >= 0 {
		newest, err := s.daemon.Logs(ctx, 0, 0)
		if err != nil {
			return err
		}
		if newest.Last > uint64(tail) {
			after = newest.Last - uint64(tail)
		}
	}
	after, err := printLogs(ctx, s, w, after)
	if err != nil || !follow {
		return err
	}
	ticker := time.NewTicker(logFollowInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		if after, err = printLogs(ctx, s, w, after); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// printLogs prints every entry after the sequence number after, and returns
// the sequence number of the last entry that it printed. A daemon that
// started again counts from 1, so mupctl starts again from its first entry.
func printLogs(ctx context.Context, s invocation, w io.Writer, after uint64) (uint64, error) {
	for {
		list, err := s.daemon.Logs(ctx, after, api.MaxLogLimit)
		if err != nil {
			return after, err
		}
		if list.Last < after {
			after = 0
			continue
		}
		for _, entry := range list.Entries {
			if s.output == "json" {
				if err := json.NewEncoder(w).Encode(entry); err != nil {
					return after, err
				}
			} else if _, err := fmt.Fprintln(w, entry.Line); err != nil {
				return after, err
			}
			after = entry.Seq
		}
		if len(list.Entries) == 0 || after >= list.Last {
			return after, nil
		}
	}
}
