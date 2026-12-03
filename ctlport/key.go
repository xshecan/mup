// Package ctlport carries the control API of a mup daemon over one encrypted
// UDP port. Each command is one request packet and one or more reply packets.
// There is no handshake and no session. The daemon answers only the one public
// key of its configuration, and it sends nothing back to any other packet.
package ctlport

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// KeyLength is the length of a Curve25519 key.
const KeyLength = 32

// Key is a Curve25519 key in the WireGuard format: a private key from
// wg genkey, or a public key from wg pubkey.
type Key [KeyLength]byte

// errKeyHint is the advice of a bad key.
const errKeyHint = "use the base64 of 32 bytes, as wg genkey and wg pubkey print it"

// ParseKey reads a key in the base64 form that wg prints.
func ParseKey(raw string) (Key, error) {
	text := strings.TrimSpace(raw)
	decoded, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || len(decoded) != KeyLength {
		return Key{}, fmt.Errorf("invalid key %q: %s", raw, errKeyHint)
	}
	return Key(decoded), nil
}

// GenerateKey returns a new private key, as wg genkey makes it.
func GenerateKey() (Key, error) {
	var key Key
	if _, err := rand.Read(key[:]); err != nil {
		return Key{}, err
	}
	key[0] &= 248
	key[31] = (key[31] & 127) | 64
	return key, nil
}

// PublicKey returns the public key of a private key.
func PublicKey(private Key) (Key, error) {
	public, err := curve25519.X25519(private[:], curve25519.Basepoint)
	if err != nil {
		return Key{}, err
	}
	return Key(public), nil
}

// IsZero reports whether the key is all zeros, which is the value of a key
// that is not set.
func (k Key) IsZero() bool {
	return k == Key{}
}

// String returns the base64 form of the key.
func (k Key) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

// MarshalText writes the base64 form of the key.
func (k Key) MarshalText() ([]byte, error) {
	return []byte(k.String()), nil
}

// UnmarshalText reads the base64 form of the key.
func (k *Key) UnmarshalText(text []byte) error {
	parsed, err := ParseKey(string(text))
	if err != nil {
		return err
	}
	*k = parsed
	return nil
}

// CheckPair checks that a private key and the public key of the other side
// give a shared value. A public key of a small order gives all zeros, and it
// is an error.
func CheckPair(private, peer Key) error {
	if private.IsZero() {
		return errors.New("the private key is all zeros: " + errKeyHint)
	}
	if peer.IsZero() {
		return errors.New("the public key is all zeros: " + errKeyHint)
	}
	if _, err := curve25519.X25519(private[:], peer[:]); err != nil {
		return fmt.Errorf("the public key %s is not a usable Curve25519 key: %s", peer, errKeyHint)
	}
	return nil
}
