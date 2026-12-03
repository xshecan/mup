package router

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"testing"

	"golang.org/x/crypto/blake2s"
)

func words(b []byte) [16]uint32 {
	var padded [64]byte
	copy(padded[:], b)
	var w [16]uint32
	for i := range w {
		w[i] = binary.LittleEndian.Uint32(padded[i*4:])
	}
	return w
}

func TestCompressKnownAnswer(t *testing.T) {
	h := iv
	h[0] ^= 0x01010020
	block := words([]byte("abc"))
	compress(&h, &block, 3, true)
	var got [32]byte
	for i, w := range h {
		binary.LittleEndian.PutUint32(got[i*4:], w)
	}
	want, _ := hex.DecodeString("508C5E8C327C14E2E1A72BA34EEB452F37458B209ED63A294D999B4C86675982")
	if !bytes.Equal(got[:], want) {
		t.Fatalf("got %x, want %x", got, want)
	}
	if lib := blake2s.Sum256([]byte("abc")); lib != got {
		t.Fatalf("library gives %x", lib)
	}
}

func TestMac1StateMatchesMac1(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for n := 0; n < 500; n++ {
		var key [32]byte
		init := make([]byte, 148)
		for i := range key {
			key[i] = byte(r.Uint32())
		}
		for i := range init {
			init[i] = byte(r.Uint32())
		}
		h := Mac1State(key)
		b1 := words(init[:64])
		compress(&h, &b1, 128, false)
		b2 := words(init[64:116])
		compress(&h, &b2, 180, true)
		var got [16]byte
		for i := 0; i < 4; i++ {
			binary.LittleEndian.PutUint32(got[i*4:], h[i])
		}
		if want := Mac1(key, init); got != want {
			t.Fatalf("round %d: got %x, want %x", n, got, want)
		}
	}
}

func TestMac1Key(t *testing.T) {
	var pub [32]byte
	for i := range pub {
		pub[i] = byte(i)
	}
	want := blake2s.Sum256(append([]byte("mac1----"), pub[:]...))
	if got := Mac1Key(pub); got != want {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestMac1ShortPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic on a 115-byte initiation")
		}
	}()
	Mac1([32]byte{}, make([]byte, 115))
}
