package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory = 64 * 1024
	argonTime = 3
	argonThreads = 2
	argonKeyLength = 32
	argonSaltLength = 16
)

// HashPassword returns a self-describing Argon2id hash suitable for storage.
func HashPassword(password string) (string, error) {
	if len(password) < 12 { return "", errors.New("password must contain at least 12 bytes") }
	salt := make([]byte, argonSaltLength)
	if _, err := rand.Read(salt); err != nil { return "", fmt.Errorf("generate password salt: %w", err) }
	hash := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLength)
	encoded := fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
	return encoded, nil
}

func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" { return false }
	params := strings.Split(parts[3], ",")
	if len(params) != 3 { return false }
	values := make(map[string]uint32, 3)
	for _, item := range params {
		pair := strings.SplitN(item, "=", 2)
		if len(pair) != 2 { return false }
		value, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil { return false }
		values[pair[0]] = uint32(value)
	}
	memory, okM := values["m"]
	iterations, okT := values["t"]
	threads, okP := values["p"]
	if !okM || !okT || !okP || memory < 8*1024 || memory > 1024*1024 || iterations < 1 || iterations > 10 || threads < 1 || threads > 16 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 { return false }
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expected) < 16 || len(expected) > 64 { return false }
	actual := argon2.IDKey([]byte(password), salt, iterations, memory, uint8(threads), uint32(len(expected)))
	return subtle.ConstantTimeCompare(actual, expected) == 1
}
