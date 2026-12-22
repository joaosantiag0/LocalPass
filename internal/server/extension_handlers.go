package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/joaosantiago/localpass/internal/totp"
	"github.com/joaosantiago/localpass/internal/vault"
)

// No P1 a extensão fala apenas com o Native Messaging host. Qualquer rota HTTP
// antiga responde 410: nenhuma senha, token ou metadado trafega por HTTP para a
// extensão.
func (s *Server) handleExtensionHTTPGone(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusGone, "o caminho HTTP da extensão foi removido; use o Native Messaging host")
}

// extensionCredential é metadata-only. Nunca inclui senha, segredo TOTP ou nota.
type extensionCredential struct {
	ItemID       string `json:"itemId"`
	AccountIndex int    `json:"accountIndex"`
	Type         string `json:"type"`
	Label        string `json:"label"`
	Username     string `json:"username"`
	HasTOTP      bool   `json:"hasTotp"`
}

type fillGrant struct {
	// DeviceID vincula o grant ao dispositivo autenticado que o pediu: outro
	// navegador pareado não pode resgatar o segredo mesmo com o grantId.
	DeviceID     string
	Origin       string
	TabID        int
	FrameID      int
	ItemID       string
	AccountIndex int
	Gen          uint64
	ExpiresAt    time.Time
}

func normalizeWebOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

func (s *Server) itemMatchesOrigin(item *vault.Item, origin string) bool {
	switch item.Type {
	case vault.TypeSite:
		if item.Site == nil {
			return false
		}
		rawURL := strings.TrimSpace(item.Site.URL)
		if rawURL == "" {
			rawURL = strings.TrimSpace(item.Site.Domain)
		}
		return urlMatchesOrigin(rawURL, origin)
	case vault.TypePassword:
		if item.Password == nil {
			return false
		}
		return urlMatchesOrigin(item.Password.URL, origin)
	}
	return false
}

// urlMatchesOrigin compara host registrável e, quando a URL do item tem porta
// explícita, exige a mesma porta. HTTPS pode substituir HTTP salvo (upgrade),
// mas HTTP na aba é bloqueado antes do fill.
func urlMatchesOrigin(rawURL, origin string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	iu, err := url.Parse(rawURL)
	if err != nil || iu.Host == "" {
		return false
	}
	ou, err := url.Parse(origin)
	if err != nil || ou.Host == "" {
		return false
	}
	itemHost := strings.TrimPrefix(strings.ToLower(iu.Hostname()), "www.")
	originHost := strings.TrimPrefix(strings.ToLower(ou.Hostname()), "www.")
	if itemHost == "" || itemHost != originHost {
		return false
	}
	return normalizedPort(iu) == normalizedPort(ou)
}

func normalizedPort(u *url.URL) string {
	p := u.Port()
	switch {
	case strings.EqualFold(u.Scheme, "https") && p == "443":
		return ""
	case strings.EqualFold(u.Scheme, "http") && p == "80":
		return ""
	}
	return p
}

func checkAccountIndex(item *vault.Item, index int) error {
	switch item.Type {
	case vault.TypeSite:
		if item.Site == nil || index < 0 || index >= len(item.Site.Accounts) {
			return fmt.Errorf("conta inválida")
		}
	case vault.TypePassword:
		if index != 0 {
			return fmt.Errorf("conta inválida")
		}
	case vault.TypeTOTP:
		return fmt.Errorf("2FA autônomo não é preenchido no navegador")
	default:
		return fmt.Errorf("item não preenchível")
	}
	return nil
}

func extractCredential(item *vault.Item, index int) (string, string, string, error) {
	switch item.Type {
	case vault.TypeSite:
		if item.Site == nil || index < 0 || index >= len(item.Site.Accounts) {
			return "", "", "", fmt.Errorf("conta inválida")
		}
		acc := item.Site.Accounts[index]
		return acc.Username, acc.Password, acc.TOTP, nil
	case vault.TypePassword:
		if item.Password == nil {
			return "", "", "", fmt.Errorf("dados de senha ausentes")
		}
		return item.Password.Username, item.Password.Password, "", nil
	case vault.TypeTOTP:
		if item.TOTP == nil {
			return "", "", "", fmt.Errorf("dados do 2FA ausentes")
		}
		return "", "", item.TOTP.Secret, nil
	}
	return "", "", "", fmt.Errorf("item não preenchível")
}

func (s *Server) cleanupGrantsLocked() {
	now := time.Now()
	for id, g := range s.fillGrants {
		if now.After(g.ExpiresAt) {
			delete(s.fillGrants, id)
		}
	}
	for id, until := range s.usedGrants {
		if now.After(until) {
			delete(s.usedGrants, id)
		}
	}
}

func (s *Server) matchCredentials(origin string) ([]extensionCredential, error) {
	summaries, err := s.vault.List("")
	if err != nil {
		return nil, err
	}
	out := make([]extensionCredential, 0)
	for _, sum := range summaries {
		item, err := s.vault.Get(sum.ID)
		if err != nil {
			continue
		}
		switch item.Type {
		case vault.TypeSite:
			if item.Site == nil || !s.itemMatchesOrigin(item, origin) {
				continue
			}
			for i, acc := range item.Site.Accounts {
				out = append(out, extensionCredential{
					ItemID:       item.ID,
					AccountIndex: i,
					Type:         "site",
					Label:        acc.Label,
					Username:     acc.Username,
					HasTOTP:      strings.TrimSpace(acc.TOTP) != "",
				})
			}
		case vault.TypePassword:
			if item.Password == nil || !s.itemMatchesOrigin(item, origin) {
				continue
			}
			out = append(out, extensionCredential{
				ItemID:       item.ID,
				AccountIndex: 0,
				Type:         "password",
				Label:        item.Title,
				Username:     item.Password.Username,
				HasTOTP:      false,
			})
		}
	}
	return out, nil
}

// generateTOTPCode é compartilhado pelo fill nativo.
func generateTOTPCode(secret string, now time.Time) (string, int) {
	if strings.TrimSpace(secret) == "" {
		return "", 0
	}
	if code, remaining, err := totp.Generate(secret, now); err == nil {
		return code, remaining
	}
	return "", 0
}
