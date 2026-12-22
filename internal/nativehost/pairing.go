package nativehost

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ProtocolVersion identifica o material assinado e o esquema de pareamento.
// Mudou de v1 (HMAC simétrico) para v2 (assinatura Ed25519/ECDSA): dispositivos
// pareados no esquema antigo são invalidadados e exigem re-pareamento.
const ProtocolVersion = "localpass-nmh-v2"

// Algoritmos de chave de dispositivo suportados. A extensão tenta Ed25519
// (WebCrypto / Secure Curves, Chrome 137+) e cai para ECDSA P-256 quando o
// Chrome alvo não expõe Ed25519.
const (
	AlgEd25519   = "Ed25519"
	AlgECDSAP256 = "ECDSA-P256"
)

// NewNonce gera o nonce por sessão do Native Messaging host.
func NewNonce() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NewDeviceID gera o identificador público do dispositivo.
func NewDeviceID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// ChallengeMessage é o material assinado: versão do protocolo + nonce da
// sessão. O servidor nunca precisa da chave privada para verificar.
func ChallengeMessage(nonce string) []byte {
	return []byte(ProtocolVersion + "\n" + nonce)
}

// NormalizeDeviceAlgorithm devolve o identificador canônico do algoritmo ou ""
// quando não suportado. Aceita as formas que o WebCrypto usa.
func NormalizeDeviceAlgorithm(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "ED25519":
		return AlgEd25519
	case "ECDSA-P256", "ECDSA_P256", "P-256", "ECDSA":
		return AlgECDSAP256
	default:
		return ""
	}
}

// DevicePublicKey decodifica a chave pública em SPKI (exportKey("spki") do
// WebCrypto) e confere que ela é do tipo/curva anunciado.
func DevicePublicKey(alg, publicKeyB64 string) (interface{}, error) {
	canonical := NormalizeDeviceAlgorithm(alg)
	if canonical == "" {
		return nil, fmt.Errorf("algoritmo de dispositivo não suportado: %q", alg)
	}
	raw := strings.TrimSpace(publicKeyB64)
	if raw == "" {
		return nil, errors.New("chave pública do dispositivo vazia")
	}
	der, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, errors.New("chave pública do dispositivo não é base64")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("chave pública do dispositivo inválida: %w", err)
	}
	switch canonical {
	case AlgEd25519:
		pub, ok := parsed.(ed25519.PublicKey)
		if !ok || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("chave pública não é Ed25519")
		}
		return pub, nil
	case AlgECDSAP256:
		pub, ok := parsed.(*ecdsa.PublicKey)
		if !ok || pub.Curve != elliptic.P256() || pub.X == nil || pub.Y == nil {
			return nil, errors.New("chave pública não é ECDSA P-256")
		}
		return pub, nil
	}
	return nil, errors.New("algoritmo de dispositivo não suportado")
}

// ValidateDevicePublicKey aceita só chaves públicas coerentes com o algoritmo.
func ValidateDevicePublicKey(alg, publicKeyB64 string) error {
	_, err := DevicePublicKey(alg, publicKeyB64)
	return err
}

// VerifySignature confere a assinatura do material de desafio com a chave
// pública do dispositivo. A verificação é a única operação que o daemon faz com
// a credencial: não existe segredo de dispositivo no servidor.
func VerifySignature(alg, publicKeyB64, nonce, signatureB64 string) bool {
	if strings.TrimSpace(nonce) == "" || strings.TrimSpace(signatureB64) == "" {
		return false
	}
	pub, err := DevicePublicKey(alg, publicKeyB64)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil {
		return false
	}
	msg := ChallengeMessage(nonce)
	switch key := pub.(type) {
	case ed25519.PublicKey:
		return len(sig) == ed25519.SignatureSize && ed25519.Verify(key, msg, sig)
	case *ecdsa.PublicKey:
		r, s, ok := decodeECDSASignature(sig)
		if !ok {
			return false
		}
		digest := sha256.Sum256(msg)
		return ecdsa.Verify(key, digest[:], r, s)
	}
	return false
}

// decodeECDSASignature aceita a forma do WebCrypto (r||s, 64 bytes para
// P-256) e também DER/ASN.1, para não depender de detalhe de implementação.
func decodeECDSASignature(sig []byte) (r, s *big.Int, ok bool) {
	const half = 32
	if len(sig) == 2*half {
		return new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:]), true
	}
	var parsed struct {
		R, S *big.Int
	}
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil || len(rest) != 0 || parsed.R == nil || parsed.S == nil {
		return nil, nil, false
	}
	return parsed.R, parsed.S, true
}

// ValidateExtensionID aceita o ID de 32 caracteres a-p do Chrome.
func ValidateExtensionID(id string) bool {
	id = strings.TrimSpace(id)
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if r < 'a' || r > 'p' {
			return false
		}
	}
	return true
}

// ExtensionOrigin devolve a origem exata usada no manifest do host.
func ExtensionOrigin(id string) string {
	id = strings.TrimSpace(id)
	if !ValidateExtensionID(id) {
		return ""
	}
	return "chrome-extension://" + id
}

// NormalizeOrigin valida uma origem chrome-extension:// e devolve a forma
// canônica sem barra final. Aceita um ID puro.
func NormalizeOrigin(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimSuffix(raw, "/")
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "chrome-extension://" + raw
	}
	if !strings.HasPrefix(raw, "chrome-extension://") {
		return ""
	}
	id := strings.TrimPrefix(raw, "chrome-extension://")
	if !ValidateExtensionID(id) {
		return ""
	}
	return "chrome-extension://" + id
}
