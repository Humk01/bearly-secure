package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength   = 128
	memoryKiB   = 19 * 1024
	iterations  = 2
	parallelism = 1
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", fmt.Errorf("password must not exceed %d characters", MaxLength)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	derivedKey := argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
	hashData := argon2idHash{
		version:     argon2.Version,
		memoryKiB:   19 * 1024,
		iterations:  2,
		parallelism: 1,
		salt:        salt,
		derivedKey:  derivedKey,
	}
	return encodeArgon2idHash(hashData), nil
}

func Verify(password, encodedHash string) bool {
	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	if strings.HasPrefix(encodedHash, "$argon2id$") {
		hashData, found := parseArgon2idHash(encodedHash)
		if !found || hashData.version != argon2.Version {
			return false
		}
		candidateHash := argon2.IDKey(
			[]byte(password),
			hashData.salt,
			hashData.iterations,
			hashData.memoryKiB,
			hashData.parallelism,
			uint32(len(hashData.derivedKey)),
		)
		return subtle.ConstantTimeCompare(candidateHash, hashData.derivedKey) == 1
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if !ok {
		return false
	}
	candidateHash := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
}

func NeedsRehash(encodedHash string) bool {
	if len(encodedHash) == 64 {
		_, err := hex.DecodeString(encodedHash)
		return err == nil
	}
	hashData, found := parseArgon2idHash(encodedHash)
	if !found {
		return false
	}

	return hashData.version != argon2.Version ||
		hashData.memoryKiB != memoryKiB ||
		hashData.iterations != iterations ||
		hashData.parallelism != parallelism ||
		len(hashData.derivedKey) != 32
}
