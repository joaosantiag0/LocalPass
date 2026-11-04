package totp

import (
	"errors"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

func Generate(secret string, now time.Time) (string, int, error) {
	secret = strings.TrimSpace(secret)
	secret = strings.ReplaceAll(secret, " ", "")
	if secret == "" {
		return "", 0, errors.New("segredo TOTP vazio")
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
