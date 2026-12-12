package nativehost

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
)

// Version do protocolo de challenge-response. Muda quando a derivação da prova
// muda, invalidando MACs antigos sem ambiguidade.
const ProtocolVersion = "localpass-nmh-v1"

// NewSecret gera o segredo de dispositivo (256 bits). Ele é entregue uma única
// vez no pareamento e fica apenas no perfil do Chrome e no banco local do
// daemon; depois disso só trafega como entrada de HMAC.
func NewSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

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

// ChallengeMAC calcula a prova HMAC-SHA256 do nonce da sessão. A chave é o
// segredo hexadecimal decodificado (mesma representação usada pelo WebCrypto da
// extensão). Não inclui timestamp porque o nonce é de uso único e expira no
// servidor.
func ChallengeMAC(secret, nonce string) (string, error) {
	if strings.TrimSpace(secret) == "" || strings.TrimSpace(nonce) == "" {
		return "", errors.New("segredo/nonce vazio")
	}
	key, err := hex.DecodeString(strings.TrimSpace(secret))
	if err != nil || len(key) == 0 {
		return "", errors.New("segredo não é hexadecimal")
	}
	mac := hmac.New(sha256.New, key)
	if _, err := mac.Write([]byte(ProtocolVersion + "\n" + nonce)); err != nil {
		return "", err
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// VerifyMAC compara em tempo constante.
func VerifyMAC(secret, nonce, got string) bool {
	want, err := ChallengeMAC(secret, nonce)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(strings.ToLower(strings.TrimSpace(got)))) == 1
}

// HashSecret é usado para índices/diagnóstico; a verificação do challenge
// precisa do segredo em si, que fica no banco local do daemon.
func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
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
