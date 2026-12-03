// Package router holds helpers for the mac1 field of a WireGuard handshake
// initiation.
package router

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/blake2s"
)

// macInput is the number of initiation bytes that mac1 covers.
const macInput = 116

var iv = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var sigma = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

// Mac1Key returns the mac1 key of a server: BLAKE2s-256 of "mac1----" and
// the public key of the server.
func Mac1Key(serverPublicKey [32]byte) [32]byte {
	var in [8 + 32]byte
	copy(in[:], "mac1----")
	copy(in[8:], serverPublicKey[:])
	return blake2s.Sum256(in[:])
}

// Mac1 returns the mac1 of an initiation. It reads the first 116 bytes and
// ignores the rest. It panics if the initiation is shorter than 116 bytes.
func Mac1(key [32]byte, initiation []byte) [16]byte {
	if len(initiation) < macInput {
		panic(fmt.Sprintf("router: initiation has %d bytes, need at least %d", len(initiation), macInput))
	}
	h, err := blake2s.New128(key[:])
	if err != nil {
		panic("router: " + err.Error())
	}
	h.Write(initiation[:macInput])
	var out [16]byte
	h.Sum(out[:0])
	return out
}

// Mac1State returns the BLAKE2s chaining value after the key block of a
// keyed BLAKE2s with a 32-byte key and a 16-byte output. The BPF program
// continues from this state with the bytes of the initiation.
func Mac1State(key [32]byte) [8]uint32 {
	h := iv
	h[0] ^= 0x01010000 ^ (32 << 8) ^ 16
	var block [16]uint32
	for i := 0; i < 8; i++ {
		block[i] = binary.LittleEndian.Uint32(key[i*4:])
	}
	compress(&h, &block, 64, false)
	return h
}

// compress is the BLAKE2s compression function of RFC 7693.
func compress(h *[8]uint32, block *[16]uint32, counter uint64, final bool) {
	var v [16]uint32
	copy(v[:8], h[:])
	copy(v[8:], iv[:])
	v[12] ^= uint32(counter)
	v[13] ^= uint32(counter >> 32)
	if final {
		v[14] = ^v[14]
	}
	for r := 0; r < 10; r++ {
		s := &sigma[r]
		g(&v, 0, 4, 8, 12, block[s[0]], block[s[1]])
		g(&v, 1, 5, 9, 13, block[s[2]], block[s[3]])
		g(&v, 2, 6, 10, 14, block[s[4]], block[s[5]])
		g(&v, 3, 7, 11, 15, block[s[6]], block[s[7]])
		g(&v, 0, 5, 10, 15, block[s[8]], block[s[9]])
		g(&v, 1, 6, 11, 12, block[s[10]], block[s[11]])
		g(&v, 2, 7, 8, 13, block[s[12]], block[s[13]])
		g(&v, 3, 4, 9, 14, block[s[14]], block[s[15]])
	}
	for i := range h {
		h[i] ^= v[i] ^ v[i+8]
	}
}

func g(v *[16]uint32, a, b, c, d int, x, y uint32) {
	v[a] += v[b] + x
	v[d] = rotr(v[d]^v[a], 16)
	v[c] += v[d]
	v[b] = rotr(v[b]^v[c], 12)
	v[a] += v[b] + y
	v[d] = rotr(v[d]^v[a], 8)
	v[c] += v[d]
	v[b] = rotr(v[b]^v[c], 7)
}

func rotr(x uint32, n uint) uint32 {
	return x>>n | x<<(32-n)
}
