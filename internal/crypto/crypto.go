package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	SaltLen   = 16
	KeyLen    = 32
	Verifier  = "localpass-verifier-v1"
	TimeCost  = 3
	MemCost   = 64 * 1024
	Threads   = 4
)

type KDFParams struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory"`
	Threads uint8  `json:"threads"`
	KeyLen  uint32 `json:"keyLen"`
}

func DefaultKDFParams() KDFParams {
	return KDFParams{
		Time:    TimeCost,
		Memory:  MemCost,
		Threads: Threads,
		KeyLen:  KeyLen,
	}
}

func NewSalt() ([]byte, error) {
	s := make([]byte, SaltLen)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

func DeriveKey(password string, salt []byte, p KDFParams) []byte {
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
}

func Encrypt(key []byte, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := aead.Seal(nonce, nonce, plaintext, nil)
	return out, nil
}

func Decrypt(key []byte, ciphertext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	nonce := ciphertext[:aead.NonceSize()]
	return aead.Open(nil, nonce, ciphertext[aead.NonceSize():], nil)
}

func MakeVerifierBlob(key []byte) ([]byte, error) {
	return Encrypt(key, []byte(Verifier))
}

func CheckKey(key []byte, blob []byte) error {
	plain, err := Decrypt(key, blob)
	if err != nil {
		return errors.New("senha mestra incorreta")
	}
	if string(plain) != Verifier {
		return errors.New("senha mestra incorreta")
	}
	return nil
}

func EncodeBlob(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func DecodeBlob(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func EncodeSalt(s []byte) string {
	return base64.StdEncoding.EncodeToString(s)
}

func DecodeSalt(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(b) != SaltLen {
		return nil, fmt.Errorf("invalid salt length")
	}
	return b, nil
}

// Zeroize clears a sensitive byte slice from memory by overwriting it with zeros.
func Zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

