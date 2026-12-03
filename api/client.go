package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// ResponseError is an error that the daemon returned.
type ResponseError struct {
	StatusCode int
	Message    string
}

func (e *ResponseError) Error() string {
	return e.Message
}

// DaemonClient calls the control API of one daemon.
type DaemonClient struct {
	baseURL string
	http    *http.Client
}

// NewDaemonClient returns a client for the daemon that listens on socketPath.
func NewDaemonClient(socketPath string) *DaemonClient {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return NewHTTPDaemonClient("http://mup", &http.Client{Transport: transport, Timeout: 10 * time.Second})
}

// NewHTTPDaemonClient returns a client for a daemon at baseURL. Tests use it with
// an httptest server.
func NewHTTPDaemonClient(baseURL string, client *http.Client) *DaemonClient {
	return &DaemonClient{baseURL: baseURL, http: client}
}

func (c *DaemonClient) Status(ctx context.Context) (Status, error) {
	var status Status
	err := c.do(ctx, http.MethodGet, "/v1/status", nil, &status)
	return status, err
}

func (c *DaemonClient) Paths(ctx context.Context) ([]Path, error) {
	var paths []Path
	err := c.do(ctx, http.MethodGet, "/v1/paths", nil, &paths)
	return paths, err
}

func (c *DaemonClient) AddPath(ctx context.Context, path string, server string) (Path, error) {
	var added Path
	err := c.do(ctx, http.MethodPost, "/v1/paths", AddPathRequest{Path: path, Server: server}, &added)
	return added, err
}

func (c *DaemonClient) DeletePath(ctx context.Context, id int) error {
	return c.do(ctx, http.MethodDelete, "/v1/paths/"+strconv.Itoa(id), nil, nil)
}

func (c *DaemonClient) SetMode(ctx context.Context, mode string, server string) error {
	return c.do(ctx, http.MethodPut, "/v1/mode", ModeRequest{Mode: mode, Server: server}, nil)
}

// AddEgressPath adds an egress path to a group with separate egress paths.
func (c *DaemonClient) AddEgressPath(ctx context.Context, path string, server string) (Path, error) {
	var added Path
	err := c.do(ctx, http.MethodPost, "/v1/paths", AddPathRequest{Path: path, Server: server, Egress: true}, &added)
	return added, err
}

// ResetDrops sets every drop counter of the daemon to zero.
func (c *DaemonClient) ResetDrops(ctx context.Context) error {
	return c.do(ctx, http.MethodDelete, "/v1/drops", nil, nil)
}

// AddBridge adds a path through a MUP bridge to a group with separate egress
// paths: an ingress path, or an egress path with egress.
func (c *DaemonClient) AddBridge(ctx context.Context, path string, server string, egress bool) (Path, error) {
	var added Path
	err := c.do(ctx, http.MethodPost, "/v1/paths", AddPathRequest{Path: path, Server: server, Egress: egress, Bridge: true}, &added)
	return added, err
}

// DeleteEgressPath removes an egress path.
func (c *DaemonClient) DeleteEgressPath(ctx context.Context, id int) error {
	return c.do(ctx, http.MethodDelete, "/v1/paths/"+strconv.Itoa(id)+"?direction=egress", nil, nil)
}

// SetEgressMode changes the egress mode of a group with separate egress paths.
func (c *DaemonClient) SetEgressMode(ctx context.Context, mode string, server string) error {
	return c.do(ctx, http.MethodPut, "/v1/mode", ModeRequest{Mode: mode, Server: server, Egress: true}, nil)
}

func (c *DaemonClient) Peers(ctx context.Context) (PeerList, error) {
	var peers PeerList
	err := c.do(ctx, http.MethodGet, "/v1/peers", nil, &peers)
	return peers, err
}

func (c *DaemonClient) Clients(ctx context.Context) ([]RegisteredClient, error) {
	var clients []RegisteredClient
	err := c.do(ctx, http.MethodGet, "/v1/clients", nil, &clients)
	return clients, err
}

func (c *DaemonClient) Reflectors(ctx context.Context) (ReflectorList, error) {
	var reflectors ReflectorList
	err := c.do(ctx, http.MethodGet, "/v1/reflectors", nil, &reflectors)
	return reflectors, err
}

// Members returns the pool members of the paths with their measured quality.
func (c *DaemonClient) Members(ctx context.Context) (MemberList, error) {
	var members MemberList
	err := c.do(ctx, http.MethodGet, "/v1/members", nil, &members)
	return members, err
}

// Logs returns at most limit log entries after the sequence number after. A
// limit of zero returns no entries, only the sequence number of the newest
// entry.
func (c *DaemonClient) Logs(ctx context.Context, after uint64, limit int) (LogList, error) {
	var logs LogList
	path := "/v1/logs?after=" + strconv.FormatUint(after, 10) + "&limit=" + strconv.Itoa(limit)
	err := c.do(ctx, http.MethodGet, path, nil, &logs)
	return logs, err
}

func (c *DaemonClient) do(ctx context.Context, method, path string, request, response any) error {
	var body io.Reader
	if request != nil {
		encoded, err := json.Marshal(request)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	httpRequest, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	if request != nil {
		httpRequest.Header.Set("Content-Type", "application/json")
	}
	httpResponse, err := c.http.Do(httpRequest)
	if err != nil {
		return err
	}
	defer httpResponse.Body.Close()
	if httpResponse.StatusCode < 200 || httpResponse.StatusCode > 299 {
		var apiError Error
		if err := json.NewDecoder(httpResponse.Body).Decode(&apiError); err != nil || apiError.Error == "" {
			apiError.Error = fmt.Sprintf("daemon returned %s", httpResponse.Status)
		}
		return &ResponseError{StatusCode: httpResponse.StatusCode, Message: apiError.Error}
	}
	if response == nil {
		return nil
	}
	if err := json.NewDecoder(httpResponse.Body).Decode(response); err != nil {
		return fmt.Errorf("decode daemon response: %w", err)
	}
	return nil
}
