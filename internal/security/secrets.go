package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

const EncryptionKeySize = 32

type SecretBox struct {
	aead cipher.AEAD
}

func NewSecretBox(key []byte) (*SecretBox, error) {
	if len(key) != EncryptionKeySize { return nil, fmt.Errorf("encryption key must be exactly %d bytes", EncryptionKeySize) }
	block, err := aes.NewCipher(key)
	if err != nil { return nil, fmt.Errorf("create AES cipher: %w", err) }
	aead, err := cipher.NewGCM(block)
	if err != nil { return nil, fmt.Errorf("create AES-GCM: %w", err) }
	return &SecretBox{aead:aead}, nil
}

func GenerateEncryptionKey() ([]byte, error) {
	key := make([]byte, EncryptionKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil { return nil, fmt.Errorf("generate encryption key: %w", err) }
	return key, nil
}

// Encrypt returns nonce || ciphertext. Callers must persist the key separately
// from the database and must never log this byte slice.
func (b *SecretBox) Encrypt(plaintext []byte) ([]byte, error) {
	if b == nil || b.aead == nil { return nil, errors.New("secret box is not initialized") }
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil { return nil, fmt.Errorf("generate encryption nonce: %w", err) }
	return b.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (b *SecretBox) Decrypt(ciphertext []byte) ([]byte, error) {
	if b == nil || b.aead == nil { return nil, errors.New("secret box is not initialized") }
	nonceSize := b.aead.NonceSize()
	if len(ciphertext) < nonceSize+b.aead.Overhead() { return nil, errors.New("encrypted secret is truncated") }
	nonce := ciphertext[:nonceSize]
	plaintext, err := b.aead.Open(nil, nonce, ciphertext[nonceSize:], nil)
	if err != nil { return nil, errors.New("cannot decrypt stored secret") }
	return plaintext, nil
}
