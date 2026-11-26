package security

import (
	"bytes"
	"testing"
)

func TestSecretBoxRoundTripAndTamperDetection(t *testing.T) {
	key, err := GenerateEncryptionKey()
	if err != nil { t.Fatal(err) }
	box, err := NewSecretBox(key)
	if err != nil { t.Fatal(err) }
	plain := []byte("upstream-proxy-password")
	encrypted, err := box.Encrypt(plain)
	if err != nil { t.Fatal(err) }
	if bytes.Contains(encrypted, plain) { t.Fatal("ciphertext contains plaintext") }
	decrypted, err := box.Decrypt(encrypted)
	if err != nil { t.Fatal(err) }
	if !bytes.Equal(decrypted, plain) { t.Fatalf("decrypted value mismatch: %q",decrypted) }
	encrypted[len(encrypted)-1] ^= 0xff
	if _, err := box.Decrypt(encrypted); err == nil { t.Fatal("tampered ciphertext was accepted") }
}

func TestSecretBoxRequires32ByteKey(t *testing.T) {
	if _, err := NewSecretBox([]byte("too-short")); err == nil { t.Fatal("expected invalid key size error") }
}
