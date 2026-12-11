package ed25519strict

import (
	"crypto/ed25519"
	"testing"
)

func BenchmarkCheckPublicKey(b *testing.B) {
	public, _ := testKey(b)
	for b.Loop() {
		if CheckPublicKey(public) != nil {
			b.Fatal("refused")
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	public, private := testKey(b)
	message := []byte("a message")
	signature := ed25519.Sign(private, message)
	for b.Loop() {
		if !Verify(public, message, signature) {
			b.Fatal("refused")
		}
	}
}
