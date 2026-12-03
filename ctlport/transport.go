package ctlport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"time"
)

const (
	// DefaultWait is how long an attempt waits for a missing reply part.
	DefaultWait = 2 * time.Second
	// DefaultAttempts is the number of tries of one command.
	DefaultAttempts = 3

	// receiveBuffer asks the kernel for room for the parts of a large reply.
	receiveBuffer = 4 << 20
)

// NoAnswerError is the failure of a command that got no complete reply. The
// daemon gives no reason, so the error has none.
type NoAnswerError struct {
	Address string
}

func (e *NoAnswerError) Error() string {
	return "no answer from " + e.Address
}

// Transport is an http.RoundTripper that sends each request over the
// control port of one daemon.
type Transport struct {
	address string
	keys    clientKeys

	// Wait is how long an attempt waits for a missing part, counted from
	// the latest part. Attempts is the number of tries. Each try has a new
	// one-time key and the same request ID.
	Wait     time.Duration
	Attempts int

	now func() time.Time
}

// NewTransport returns a transport to the daemon at address, HOST:PORT.
// private is the key of mupctl, and daemon is the public key of the daemon.
func NewTransport(address string, private, daemon Key) (*Transport, error) {
	keys, err := newClientKeys(private, daemon)
	if err != nil {
		return nil, err
	}
	return &Transport{address: address, keys: keys, Wait: DefaultWait, Attempts: DefaultAttempts, now: time.Now}, nil
}

// RoundTrip sends one request and waits for its reply. After the last try
// it returns a NoAnswerError.
func (t *Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	raw, err := encodeRequest(request)
	if err != nil {
		return nil, err
	}
	var id requestID
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	ctx := request.Context()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp4", t.address)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, &NoAnswerError{Address: t.address}
	}
	defer conn.Close()
	if udp, ok := conn.(*net.UDPConn); ok {
		_ = udp.SetReadBuffer(receiveBuffer)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()
	collector := replyCollector{id: id}
	for range max(1, t.Attempts) {
		packet, key, err := t.keys.sealRequest(t.now(), id, raw)
		if err != nil {
			return nil, err
		}
		collector.keys = append(collector.keys, key)
		// A failed send counts as a lost packet. The next try sends again.
		_, _ = conn.Write(packet)
		response, complete := collector.wait(conn, t.Wait)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if complete {
			return http.ReadResponse(bufio.NewReader(bytes.NewReader(response)), request)
		}
	}
	return nil, &NoAnswerError{Address: t.address}
}

// encodeRequest writes the request in the HTTP/1.1 wire format, without the
// default User-Agent, so it fits in one datagram.
func encodeRequest(request *http.Request) ([]byte, error) {
	clone := request.Clone(request.Context())
	clone.Header.Set("User-Agent", "")
	var buffer bytes.Buffer
	if err := clone.Write(&buffer); err != nil {
		return nil, err
	}
	if buffer.Len() > maxRequestPlaintext {
		return nil, errors.New("the request is too large for one control packet")
	}
	return buffer.Bytes(), nil
}

// replyCollector gathers the parts of one reply. The parts of all tries hold
// the same response, so a part of an earlier try still counts.
type replyCollector struct {
	id    requestID
	keys  []sharedKey
	count int
	parts [][]byte
	have  int
}

// wait reads parts until the reply is complete, or until no new part comes
// for the wait time.
func (c *replyCollector) wait(conn net.Conn, wait time.Duration) ([]byte, bool) {
	buffer := make([]byte, maxReplyPacket+1)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	for {
		count, err := conn.Read(buffer)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() || errors.Is(err, net.ErrClosed) {
				return nil, false
			}
			// An ICMP error of an earlier send. Keep waiting until the
			// deadline.
			continue
		}
		if c.accept(buffer[:count]) {
			if c.have == c.count {
				return c.response(), true
			}
			_ = conn.SetReadDeadline(time.Now().Add(wait))
		}
	}
}

// accept stores a new part of the reply. It reports whether the part was new.
func (c *replyCollector) accept(packet []byte) bool {
	id, number, count, ok := replyHeader(packet)
	if !ok || id != c.id || (c.count != 0 && count != c.count) {
		return false
	}
	if c.count != 0 && c.parts[number] != nil {
		return false
	}
	for index := len(c.keys) - 1; index >= 0; index-- {
		part, ok := openReply(c.keys[index], packet)
		if !ok {
			continue
		}
		if c.count == 0 {
			c.count = count
			c.parts = make([][]byte, count)
		}
		c.parts[number] = part.plaintext
		c.have++
		return true
	}
	return false
}

func (c *replyCollector) response() []byte {
	var response []byte
	for _, part := range c.parts {
		response = append(response, part...)
	}
	return response
}
