package ctlport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

// Packet format, version 1. It is not the WireGuard handshake.
//
// Keys of one request. mupctl makes a new one-time key pair E for each
// attempt, and both sides compute two shared values:
//
//	a = X25519(E.private, daemon public)      = X25519(daemon private, E.public)
//	b = X25519(mupctl private, daemon public) = X25519(daemon private, mupctl public)
//
// HKDF-SHA256 with the input a || b and the salt
// E.public || mupctl public || daemon public gives the request key with the
// info "mup control v1 request" and the reply key with the info
// "mup control v1 reply". A value a or b of all zeros makes the packet invalid.
//
// Request, one UDP datagram of at most 1400 bytes:
//
//	0       type 1
//	1-32    E.public
//	33-56   random nonce of 24 bytes
//	57-     XChaCha20-Poly1305 ciphertext with the request key. Bytes 0-56
//	        are the associated data.
//
// The request plaintext is the send time in Unix nanoseconds (8 bytes, big
// endian), a random request ID of 16 bytes that stays the same on each
// repeat of one command, and the HTTP/1.1 request.
//
// Reply, one or more UDP datagrams:
//
//	0       type 2
//	1-16    request ID
//	17-18   part number, from 0, big endian
//	19-20   part count, big endian
//	21-44   random nonce of 24 bytes
//	45-     XChaCha20-Poly1305 ciphertext with the reply key. Bytes 0-44 are
//	        the associated data.
//
// Each part holds at most 1200 bytes of plaintext. The parts in their order
// hold the HTTP/1.1 response, which is at most 4 MiB.

const (
	typeRequest = 1
	typeReply   = 2

	// MaxRequestPacket is the largest request datagram.
	MaxRequestPacket = 1400
	// MaxPartPlaintext is the largest plaintext of one reply part.
	MaxPartPlaintext = 1200
	// MaxReply is the largest HTTP response of one command.
	MaxReply = 4 << 20

	requestIDLength     = 16
	nonceLength         = chacha20poly1305.NonceSizeX
	requestHeaderLength = 1 + KeyLength + nonceLength
	requestPrefixLength = 8 + requestIDLength
	replyHeaderLength   = 1 + requestIDLength + 2 + 2 + nonceLength
	tagLength           = chacha20poly1305.Overhead

	// maxRequestPlaintext is the room for the HTTP request in one request
	// datagram.
	maxRequestPlaintext = MaxRequestPacket - requestHeaderLength - tagLength - requestPrefixLength
	// maxReplyPacket is the largest reply datagram.
	maxReplyPacket = replyHeaderLength + MaxPartPlaintext + tagLength
	// maxParts is the part count of the largest reply.
	maxParts = (MaxReply + MaxPartPlaintext - 1) / MaxPartPlaintext

	infoRequest = "mup control v1 request"
	infoReply   = "mup control v1 reply"
)

var errInvalidPacket = errors.New("invalid control packet")

type requestID [requestIDLength]byte

// sharedKey is the key of one direction of one request.
type sharedKey [chacha20poly1305.KeySize]byte

// deriveKeys derives the request key and the reply key from the two shared
// values.
func deriveKeys(a, b []byte, ephemeral, client, daemon Key) (request, reply sharedKey, err error) {
	if isZero(a) || isZero(b) {
		return sharedKey{}, sharedKey{}, errInvalidPacket
	}
	secret := make([]byte, 0, len(a)+len(b))
	secret = append(append(secret, a...), b...)
	salt := make([]byte, 0, 3*KeyLength)
	salt = append(append(append(salt, ephemeral[:]...), client[:]...), daemon[:]...)
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte(infoRequest)), request[:]); err != nil {
		return sharedKey{}, sharedKey{}, err
	}
	if _, err := io.ReadFull(hkdf.New(sha256.New, secret, salt, []byte(infoReply)), reply[:]); err != nil {
		return sharedKey{}, sharedKey{}, err
	}
	return request, reply, nil
}

func isZero(value []byte) bool {
	var any byte
	for _, b := range value {
		any |= b
	}
	return any == 0
}

// clientKeys are the keys of mupctl for one daemon.
type clientKeys struct {
	public Key
	daemon Key
	static []byte
}

func newClientKeys(private, daemon Key) (clientKeys, error) {
	if err := CheckPair(private, daemon); err != nil {
		return clientKeys{}, err
	}
	public, err := PublicKey(private)
	if err != nil {
		return clientKeys{}, err
	}
	static, err := curve25519.X25519(private[:], daemon[:])
	if err != nil {
		return clientKeys{}, err
	}
	return clientKeys{public: public, daemon: daemon, static: static}, nil
}

// sealRequest makes the request datagram of one attempt with a new one-time
// key pair. It returns the datagram and the reply key of the attempt.
func (k clientKeys) sealRequest(sent time.Time, id requestID, httpRequest []byte) ([]byte, sharedKey, error) {
	if len(httpRequest) > maxRequestPlaintext {
		return nil, sharedKey{}, fmt.Errorf("the request has %d bytes, and the control port takes at most %d", len(httpRequest), maxRequestPlaintext)
	}
	ephemeralPrivate, err := GenerateKey()
	if err != nil {
		return nil, sharedKey{}, err
	}
	ephemeralPublic, err := PublicKey(ephemeralPrivate)
	if err != nil {
		return nil, sharedKey{}, err
	}
	a, err := curve25519.X25519(ephemeralPrivate[:], k.daemon[:])
	if err != nil {
		return nil, sharedKey{}, err
	}
	requestKey, replyKey, err := deriveKeys(a, k.static, ephemeralPublic, k.public, k.daemon)
	if err != nil {
		return nil, sharedKey{}, err
	}
	packet := make([]byte, requestHeaderLength, MaxRequestPacket)
	packet[0] = typeRequest
	copy(packet[1:], ephemeralPublic[:])
	if _, err := rand.Read(packet[1+KeyLength : requestHeaderLength]); err != nil {
		return nil, sharedKey{}, err
	}
	plaintext := make([]byte, requestPrefixLength, requestPrefixLength+len(httpRequest))
	binary.BigEndian.PutUint64(plaintext, uint64(sent.UnixNano()))
	copy(plaintext[8:], id[:])
	plaintext = append(plaintext, httpRequest...)
	aead, err := chacha20poly1305.NewX(requestKey[:])
	if err != nil {
		return nil, sharedKey{}, err
	}
	header := packet[:requestHeaderLength]
	packet = aead.Seal(packet, header[1+KeyLength:], plaintext, header)
	return packet, replyKey, nil
}

// daemonKeys are the keys of the daemon for its one mupctl key.
type daemonKeys struct {
	private Key
	public  Key
	client  Key
	static  []byte
}

func newDaemonKeys(private, client Key) (daemonKeys, error) {
	if err := CheckPair(private, client); err != nil {
		return daemonKeys{}, err
	}
	public, err := PublicKey(private)
	if err != nil {
		return daemonKeys{}, err
	}
	static, err := curve25519.X25519(private[:], client[:])
	if err != nil {
		return daemonKeys{}, err
	}
	return daemonKeys{private: private, public: public, client: client, static: static}, nil
}

// openedRequest is a request that decrypted.
type openedRequest struct {
	ephemeral Key
	sent      time.Time
	id        requestID
	http      []byte
	replyKey  sharedKey
}

// openRequest decrypts a request datagram. Any failure is errInvalidPacket.
func (k daemonKeys) openRequest(packet []byte) (openedRequest, error) {
	if len(packet) < requestHeaderLength+tagLength+requestPrefixLength || len(packet) > MaxRequestPacket || packet[0] != typeRequest {
		return openedRequest{}, errInvalidPacket
	}
	ephemeral := Key(packet[1 : 1+KeyLength])
	a, err := curve25519.X25519(k.private[:], ephemeral[:])
	if err != nil {
		return openedRequest{}, errInvalidPacket
	}
	requestKey, replyKey, err := deriveKeys(a, k.static, ephemeral, k.client, k.public)
	if err != nil {
		return openedRequest{}, errInvalidPacket
	}
	aead, err := chacha20poly1305.NewX(requestKey[:])
	if err != nil {
		return openedRequest{}, errInvalidPacket
	}
	header := packet[:requestHeaderLength]
	plaintext, err := aead.Open(nil, header[1+KeyLength:], packet[requestHeaderLength:], header)
	if err != nil || len(plaintext) < requestPrefixLength {
		return openedRequest{}, errInvalidPacket
	}
	opened := openedRequest{
		ephemeral: ephemeral,
		sent:      time.Unix(0, int64(binary.BigEndian.Uint64(plaintext))),
		id:        requestID(plaintext[8:requestPrefixLength]),
		http:      plaintext[requestPrefixLength:],
		replyKey:  replyKey,
	}
	return opened, nil
}

// sealReply splits a response into reply datagrams, encrypted with the
// reply key of one attempt.
func sealReply(key sharedKey, id requestID, response []byte) ([][]byte, error) {
	if len(response) > MaxReply {
		return nil, fmt.Errorf("the reply has %d bytes, and the control port sends at most %d", len(response), MaxReply)
	}
	count := max(1, (len(response)+MaxPartPlaintext-1)/MaxPartPlaintext)
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return nil, err
	}
	packets := make([][]byte, 0, count)
	for number := range count {
		part := response[min(number*MaxPartPlaintext, len(response)):min((number+1)*MaxPartPlaintext, len(response))]
		packet := make([]byte, replyHeaderLength, replyHeaderLength+len(part)+tagLength)
		packet[0] = typeReply
		copy(packet[1:], id[:])
		binary.BigEndian.PutUint16(packet[1+requestIDLength:], uint16(number))
		binary.BigEndian.PutUint16(packet[3+requestIDLength:], uint16(count))
		if _, err := rand.Read(packet[5+requestIDLength : replyHeaderLength]); err != nil {
			return nil, err
		}
		header := packet[:replyHeaderLength]
		packets = append(packets, aead.Seal(packet, header[5+requestIDLength:], part, header))
	}
	return packets, nil
}

// replyPart is one decrypted reply datagram.
type replyPart struct {
	number    int
	count     int
	plaintext []byte
}

// replyHeader reads the request ID, the part number, and the part count of
// a reply datagram.
func replyHeader(packet []byte) (requestID, int, int, bool) {
	if len(packet) < replyHeaderLength+tagLength || len(packet) > maxReplyPacket || packet[0] != typeReply {
		return requestID{}, 0, 0, false
	}
	id := requestID(packet[1 : 1+requestIDLength])
	number := int(binary.BigEndian.Uint16(packet[1+requestIDLength:]))
	count := int(binary.BigEndian.Uint16(packet[3+requestIDLength:]))
	if count == 0 || count > maxParts || number >= count {
		return requestID{}, 0, 0, false
	}
	return id, number, count, true
}

// openReply decrypts a reply datagram with the reply key of one attempt.
func openReply(key sharedKey, packet []byte) (replyPart, bool) {
	_, number, count, ok := replyHeader(packet)
	if !ok {
		return replyPart{}, false
	}
	aead, err := chacha20poly1305.NewX(key[:])
	if err != nil {
		return replyPart{}, false
	}
	header := packet[:replyHeaderLength]
	plaintext, err := aead.Open(nil, header[5+requestIDLength:], packet[replyHeaderLength:], header)
	if err != nil || len(plaintext) > MaxPartPlaintext {
		return replyPart{}, false
	}
	return replyPart{number: number, count: count, plaintext: plaintext}, true
}
