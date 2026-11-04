package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/joaosantiago/localpass/internal/domain"
	"github.com/joaosantiago/localpass/internal/totp"
	"github.com/joaosantiago/localpass/internal/vault"
)

type extensionCredential struct {
	ItemID       string `json:"itemId"`
	AccountIndex int    `json:"accountIndex"`
	Type         string `json:"type"`
	Label        string `json:"label"`
	Username     string `json:"username"`
	Password     string `json:"password"`
	HasTOTP      bool   `json:"hasTotp"`
}

func (s *Server) issueExtToken() string {
	s.tokenMu.Lock()
	s.extToken = randomToken()
	t := s.extToken
	s.tokenMu.Unlock()
	return t
}

func (s *Server) clearExtToken() {
	s.tokenMu.Lock()
	s.extToken = ""
	s.tokenMu.Unlock()
}

func (s *Server) authorizedExtension(r *http.Request) bool {
	if s.authorized(r) {
		return true
	}
	s.tokenMu.RLock()
	want := s.extToken
	s.tokenMu.RUnlock()
	if want == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		if strings.TrimPrefix(auth, "Bearer ") == want {
			s.touchActivity()
			return true
		}
	}
	return false
}

func (s *Server) handleExtensionStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	s.tokenMu.RLock()
	ext := s.extToken != ""
	s.tokenMu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"unlocked":  s.vault.IsUnlocked(),
		"connected": ext,
	})
}

func (s *Server) handleExtensionConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "desbloqueie o cofre no app primeiro")
		return
	}
	tok := s.issueExtToken()
	writeJSON(w, http.StatusOK, map[string]string{
		"token": tok,
	})
}

func (s *Server) handleExtensionMatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorizedExtension(r) {
		writeErr(w, http.StatusUnauthorized, "extensão não conectada ou cofre bloqueado")
		return
	}
	if !s.vault.IsUnlocked() {
		writeErr(w, http.StatusUnauthorized, "cofre bloqueado")
		return
	}
	pageURL := r.URL.Query().Get("url")
	if pageURL == "" {
		writeErr(w, http.StatusBadRequest, "parâmetro url obrigatório")
		return
	}
	host := domain.Host(pageURL)
	if host == "" {
		if u, err := url.Parse(pageURL); err == nil && u.Host != "" {
			host = domain.Host(u.Scheme + "://" + u.Host)
		}
	}
	if host == "" {
		writeJSON(w, http.StatusOK, []extensionCredential{})
		return
	}
	creds, err := s.matchCredentials(host)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if creds == nil {
		creds = []extensionCredential{}
	}
	writeJSON(w, http.StatusOK, creds)
}

func (s *Server) handleExtensionTOTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorizedExtension(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	itemID := r.URL.Query().Get("itemId")
	idxStr := r.URL.Query().Get("accountIndex")
	if itemID == "" {
		writeErr(w, http.StatusBadRequest, "itemId obrigatório")
		return
	}
	accountIndex := 0
	if idxStr != "" {
		_, _ = fmt.Sscanf(idxStr, "%d", &accountIndex)
	}
	item, err := s.vault.Get(itemID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	secret := ""
	switch item.Type {
	case vault.TypeTOTP:
		if item.TOTP != nil {
			secret = item.TOTP.Secret
		}
	case vault.TypeSite:
		if item.Site != nil && accountIndex >= 0 && accountIndex < len(item.Site.Accounts) {
			secret = item.Site.Accounts[accountIndex].TOTP
		}
	}
	if secret == "" {
		writeErr(w, http.StatusBadRequest, "sem 2FA")
		return
	}
	code, remaining, err := totp.Generate(secret, time.Now())
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"code":      code,
		"remaining": remaining,
	})
}

type extensionSaveReq struct {
	URL      string `json:"url"`
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	Label    string `json:"label"`
}

func (s *Server) handleExtensionSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorizedExtension(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	if !s.vault.IsUnlocked() {
		writeErr(w, http.StatusUnauthorized, "cofre bloqueado")
		return
	}

	var req extensionSaveReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Password = strings.TrimSpace(req.Password)
	if req.Password == "" {
		writeErr(w, http.StatusBadRequest, "senha obrigatória")
		return
	}

	host := strings.TrimSpace(req.Domain)
	if host == "" && req.URL != "" {
		host = domain.Host(req.URL)
		if host == "" {
			if u, err := url.Parse(req.URL); err == nil && u.Host != "" {
				host = domain.Host(u.Scheme + "://" + u.Host)
			}
		}
	}
	if host == "" {
		writeErr(w, http.StatusBadRequest, "domínio ou URL obrigatórios")
		return
	}

	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = req.Username
		if label == "" {
			label = host
		}
	}

	item, err := s.vault.UpsertSiteAccount(host, req.URL, req.Username, req.Password, label)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ok":     true,
		"itemId": item.ID,
	})
}

func (s *Server) matchCredentials(host string) ([]extensionCredential, error) {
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
			if item.Site == nil {
				continue
			}
			siteHost := item.Site.Domain
			if siteHost == "" {
				siteHost = domain.Host(item.Site.URL)
			}
			if siteHost != host {
				continue
			}
			for i, acc := range item.Site.Accounts {
				out = append(out, extensionCredential{
					ItemID:       item.ID,
					AccountIndex: i,
					Type:         "site",
					Label:        acc.Label,
					Username:     acc.Username,
					Password:     acc.Password,
					HasTOTP:      strings.TrimSpace(acc.TOTP) != "",
				})
			}
		case vault.TypePassword:
			if item.Password == nil {
				continue
			}
			if domain.Host(item.Password.URL) != host {
				continue
			}
			out = append(out, extensionCredential{
				ItemID:       item.ID,
				AccountIndex: 0,
				Type:         "password",
				Label:        item.Title,
				Username:     item.Password.Username,
				Password:     item.Password.Password,
				HasTOTP:      false,
			})
		case vault.TypeTOTP:
			if item.TOTP == nil || strings.TrimSpace(item.TOTP.Secret) == "" {
				continue
			}
			if !strings.Contains(strings.ToLower(item.Title), host) {
				continue
			}
			out = append(out, extensionCredential{
				ItemID:       item.ID,
				AccountIndex: 0,
				Type:         "totp",
				Label:        item.Title,
				HasTOTP:      true,
			})
		}
	}
	return out, nil
}
