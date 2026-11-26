package security

import "testing"

func TestArgon2idPasswordHash(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil { t.Fatal(err) }
	if !VerifyPassword(hash,"correct horse battery staple") { t.Fatal("valid password rejected") }
	if VerifyPassword(hash,"incorrect password") { t.Fatal("incorrect password accepted") }
}

func TestPasswordHashRejectsWeakInputAndMalformedHash(t *testing.T) {
	if _, err := HashPassword("short"); err == nil { t.Fatal("expected short password rejection") }
	if VerifyPassword("not-a-hash","anything") { t.Fatal("malformed hash accepted") }
}
