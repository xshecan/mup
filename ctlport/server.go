package ctlport

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"golang.org/x/net/ipv4"
)

const (
	// ClockWindow is the largest difference between the send time of a
	// request and the clock of the daemon.
	ClockWindow = 30 * time.Second
	// KeepTime is how long the daemon keeps a one-time public key and a
	// reply.
	KeepTime = 60 * time.Second
	// RateLimit is the number of packets that the daemon tries in one
	// second from one source address.
	RateLimit = 50
	// TotalRateLimit is the number of packets that the daemon tries in one
	// second from all source addresses together.
	TotalRateLimit = 500

	// maxSources limits the number of source addresses with a rate limit.
	// A packet from a new source over this number is dropped.
	maxSources = 4096
	// maxKeptBytes limits the memory of the kept replies. The oldest reply
	// goes first.
	maxKeptBytes = 32 << 20
	// handlerTimeout limits the context of one request.
	handlerTimeout = 10 * time.Second
	// readErrorPause slows the loop down after a read error.
	readErrorPause = 10 * time.Millisecond
)

// Server answers the requests of one mupctl key on a UDP socket. It passes
// each request to an http.Handler. It sends nothing back to a packet that
// does not decrypt, that is too old, that it saw before, or that is over the
// rate limit.
type Server struct {
	conn net.PacketConn
	// local reads the destination address of each request on an IPv4 UDP
	// socket, so that the reply leaves from that address. It is nil for
	// other sockets.
	local   *ipv4.PacketConn
	keys    daemonKeys
	handler http.Handler
	now     func() time.Time

	seen      map[Key]time.Time
	kept      map[requestID]keptReply
	keptOrder []requestID
	keptBytes int
	total     bucket
	sources   map[netip.Addr]*bucket
	swept     time.Time
}

// bucket is a token bucket of the rate limit.
type bucket struct {
	tokens   float64
	refilled time.Time
}

// take refills the bucket at rate tokens per second up to rate, and takes
// one token. It returns false when the bucket is empty.
func (b *bucket) take(now time.Time, rate float64) bool {
	if !b.refilled.IsZero() {
		if elapsed := now.Sub(b.refilled).Seconds(); elapsed > 0 {
			b.tokens = min(rate, b.tokens+elapsed*rate)
		}
	}
	b.refilled = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// keptReply is the HTTP response of a request ID, which the daemon sends
// again when the request comes again.
type keptReply struct {
	response []byte
	at       time.Time
}

// NewServer returns a server on conn. private is the key of the daemon, and
// client is the public key of mupctl.
func NewServer(conn net.PacketConn, private, client Key, handler http.Handler) (*Server, error) {
	keys, err := newDaemonKeys(private, client)
	if err != nil {
		return nil, err
	}
	return &Server{
		conn:    conn,
		local:   localAddressReader(conn),
		keys:    keys,
		handler: handler,
		now:     time.Now,
		seen:    map[Key]time.Time{},
		kept:    map[requestID]keptReply{},
		total:   bucket{tokens: TotalRateLimit},
		sources: map[netip.Addr]*bucket{},
	}, nil
}

// localAddressReader returns a reader of the destination address of each
// request, or nil when the socket cannot report it. A socket on 0.0.0.0 then
// replies from the address that the request went to, and not from the address
// of the route back. A client drops a reply from another address.
func localAddressReader(conn net.PacketConn) *ipv4.PacketConn {
	udp, ok := conn.(*net.UDPConn)
	if !ok {
		return nil
	}
	if address, ok := udp.LocalAddr().(*net.UDPAddr); !ok || address.IP.To4() == nil {
		return nil
	}
	reader := ipv4.NewPacketConn(udp)
	if err := reader.SetControlMessage(ipv4.FlagDst, true); err != nil {
		return nil
	}
	return reader
}

// Serve answers requests until ctx ends or the socket fails. It handles one
// request at a time, so a request ID that comes again while its first
// request runs waits, and then gets the kept reply.
func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { _ = s.conn.SetReadDeadline(time.Now()) })
	defer stop()
	buffer := make([]byte, MaxRequestPacket+1)
	for {
		count, source, local, err := s.read(buffer)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			time.Sleep(readErrorPause)
			continue
		}
		s.handle(ctx, buffer[:count], source, local)
	}
}

// read reads one datagram. local is the address that the datagram went to,
// or nil when the socket does not report it.
func (s *Server) read(buffer []byte) (count int, source net.Addr, local net.IP, err error) {
	if s.local == nil {
		count, source, err = s.conn.ReadFrom(buffer)
		return count, source, nil, err
	}
	count, control, source, err := s.local.ReadFrom(buffer)
	if control != nil && control.Dst.To4() != nil && !control.Dst.IsUnspecified() {
		local = control.Dst
	}
	return count, source, local, err
}

// handle answers one datagram, or drops it. local is the address that the
// datagram went to, and the reply leaves from it.
func (s *Server) handle(ctx context.Context, packet []byte, source net.Addr, local net.IP) {
	now := s.now()
	if !s.allow(now, source) {
		return
	}
	s.sweep(now)
	request, err := s.keys.openRequest(packet)
	if err != nil {
		return
	}
	if offset := now.Sub(request.sent); offset > ClockWindow || offset < -ClockWindow {
		return
	}
	if _, ok := s.seen[request.ephemeral]; ok {
		return
	}
	s.seen[request.ephemeral] = now
	if kept, ok := s.kept[request.id]; ok {
		s.send(request.replyKey, request.id, kept.response, source, local)
		return
	}
	response := s.serveHTTP(ctx, request.http, source)
	s.keep(request.id, response, now)
	s.send(request.replyKey, request.id, response, source, local)
}

// allow takes one token of the rate limit of the source address and one
// of the total rate limit. Packets of other sources then cannot use up the
// limit of a source.
func (s *Server) allow(now time.Time, source net.Addr) bool {
	address := sourceAddr(source)
	limit, ok := s.sources[address]
	if !ok {
		if len(s.sources) >= maxSources {
			return false
		}
		limit = &bucket{tokens: RateLimit}
		s.sources[address] = limit
	}
	if !limit.take(now, RateLimit) {
		return false
	}
	return s.total.take(now, TotalRateLimit)
}

// sourceAddr returns the IP address of a UDP source, or the zero address.
func sourceAddr(source net.Addr) netip.Addr {
	if udp, ok := source.(*net.UDPAddr); ok {
		if address, ok := netip.AddrFromSlice(udp.IP); ok {
			return address.Unmap()
		}
	}
	return netip.Addr{}
}

// sweep forgets the one-time keys and the replies after KeepTime.
func (s *Server) sweep(now time.Time) {
	if now.Sub(s.swept) < time.Second {
		return
	}
	s.swept = now
	for address, limit := range s.sources {
		if now.Sub(limit.refilled) > KeepTime {
			delete(s.sources, address)
		}
	}
	for key, at := range s.seen {
		if now.Sub(at) > KeepTime {
			delete(s.seen, key)
		}
	}
	for len(s.keptOrder) > 0 {
		id := s.keptOrder[0]
		if now.Sub(s.kept[id].at) <= KeepTime {
			break
		}
		s.dropOldestReply()
	}
}

func (s *Server) keep(id requestID, response []byte, now time.Time) {
	s.kept[id] = keptReply{response: response, at: now}
	s.keptOrder = append(s.keptOrder, id)
	s.keptBytes += len(response)
	for s.keptBytes > maxKeptBytes && len(s.keptOrder) > 1 {
		s.dropOldestReply()
	}
}

func (s *Server) dropOldestReply() {
	id := s.keptOrder[0]
	s.keptOrder = s.keptOrder[1:]
	s.keptBytes -= len(s.kept[id].response)
	delete(s.kept, id)
}

func (s *Server) send(key sharedKey, id requestID, response []byte, destination net.Addr, local net.IP) {
	packets, err := sealReply(key, id, response)
	if err != nil {
		return
	}
	for _, packet := range packets {
		s.write(packet, destination, local)
	}
}

// write sends one datagram from the address local. Without local, or when the
// kernel refuses local as a source, the route back picks the source address.
func (s *Server) write(packet []byte, destination net.Addr, local net.IP) {
	if s.local != nil && local != nil {
		if _, err := s.local.WriteTo(packet, &ipv4.ControlMessage{Src: local}, destination); err == nil {
			return
		}
	}
	_, _ = s.conn.WriteTo(packet, destination)
}

// serveHTTP runs one HTTP request through the handler and returns the HTTP
// response in the wire format.
func (s *Server) serveHTTP(ctx context.Context, raw []byte, source net.Addr) (response []byte) {
	request, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
	if err != nil {
		return errorResponse(http.StatusBadRequest, "the control request is not a valid HTTP request")
	}
	requestCtx, cancel := context.WithTimeout(ctx, handlerTimeout)
	defer cancel()
	request = request.WithContext(requestCtx)
	request.RemoteAddr = source.String()
	recorder := &responseRecorder{header: http.Header{}}
	defer func() {
		if recover() != nil {
			response = errorResponse(http.StatusInternalServerError, "the request failed in the daemon")
		}
	}()
	s.handler.ServeHTTP(recorder, request)
	return recorder.encode()
}

// responseRecorder keeps the response of a handler in memory.
type responseRecorder struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (r *responseRecorder) Header() http.Header { return r.header }

func (r *responseRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *responseRecorder) Write(data []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	if r.body.Len()+len(data) > MaxReply {
		r.overflow = true
		return 0, fmt.Errorf("the reply is larger than %d bytes", MaxReply)
	}
	return r.body.Write(data)
}

func (r *responseRecorder) encode() []byte {
	r.WriteHeader(http.StatusOK)
	if r.overflow {
		return errorResponse(http.StatusInternalServerError, "the reply is larger than the control port can send")
	}
	encoded := encodeResponse(r.status, r.header, r.body.Bytes())
	if len(encoded) > MaxReply {
		return errorResponse(http.StatusInternalServerError, "the reply is larger than the control port can send")
	}
	return encoded
}

func encodeResponse(status int, header http.Header, body []byte) []byte {
	response := &http.Response{
		StatusCode:    status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	var buffer bytes.Buffer
	_ = response.Write(&buffer)
	return buffer.Bytes()
}

// errorResponse is a response in the error shape of the control API.
func errorResponse(status int, message string) []byte {
	body := []byte(`{"error":` + strconv.Quote(message) + "}\n")
	header := http.Header{"Content-Type": []string{"application/json"}}
	return encodeResponse(status, header, body)
}
