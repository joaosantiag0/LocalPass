package totp

import (
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

// NormalizeSecret accepts a Base32 secret or an otpauth:// URI and returns the
// canonical Base32 secret. Unsupported otpauth parameters (digits/period/
// algorithm) are rejected explicitly instead of silently generating wrong codes.
func NormalizeSecret(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("segredo TOTP vazio")
	}
	if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", errors.New("otpauth:// inválido")
		}
		q := u.Query()
		secret := strings.TrimSpace(q.Get("secret"))
		if secret == "" {
			return "", errors.New("otpauth:// sem parâmetro secret")
		}
		if digits := q.Get("digits"); digits != "" && digits != "6" {
			return "", fmt.Errorf("otpauth:// com %s dígitos não suportado (use 6)", digits)
		}
		if period := q.Get("period"); period != "" && period != "30" {
			return "", fmt.Errorf("otpauth:// com período de %ss não suportado (use 30s)", period)
		}
		if alg := q.Get("algorithm"); alg != "" && !strings.EqualFold(alg, "SHA1") {
			return "", fmt.Errorf("otpauth:// com algoritmo %s não suportado (use SHA1)", alg)
		}
		raw = secret
	}
	secret := strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(raw))
	// Base32 sem padding é o formato usual de seeds TOTP.
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return "", errors.New("segredo TOTP Base32 inválido")
	}
	if len(decoded) < 10 {
		return "", errors.New("segredo TOTP muito curto")
	}
	return secret, nil
}

func Generate(secret string, now time.Time) (string, int, error) {
	secret, err := NormalizeSecret(secret)
	if err != nil {
		return "", 0, err
	}
	code, err := totp.GenerateCodeCustom(secret, now, totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    6,
		Algorithm: 0,
	})
	if err != nil {
		return "", 0, err
	}
	period := 30
	remaining := period - int(now.Unix()%int64(period))
	if remaining == 0 {
		remaining = period
	}
	return code, remaining, nil
}
