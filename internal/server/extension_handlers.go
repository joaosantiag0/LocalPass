package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/joaosantiago/localpass/internal/totp"
	"github.com/joaosantiago/localpass/internal/vault"
)

const (
	metaExtOrigin    = "extension_origin"
	metaExtTokenHash = "extension_token_hash"
	metaExtExpires   = "extension_token_expires"
)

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
	Origin       string
	TabID        int
	FrameID      int
	ItemID       string
	AccountIndex int
	ExpiresAt    time.Time
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Server) loadPersistedExtension() {
	origin, _ := s.vault.GetMeta(metaExtOrigin)
	hash, _ := s.vault.GetMeta(metaExtTokenHash)
	expiresStr, _ := s.vault.GetMeta(metaExtExpires)

	persistedOrigin := normalizeExtensionOrigin(origin)
	if s.envExtOrigin != "" {
		s.pairedExtOrigin = s.envExtOrigin
		if persistedOrigin != s.envExtOrigin {
			hash = ""
			expiresStr = ""
		}
	} else if persistedOrigin != "" {
		s.pairedExtOrigin = persistedOrigin
	}
	if hash != "" && expiresStr != "" {
		if exp, err := time.Parse(time.RFC3339, expiresStr); err == nil && time.Now().Before(exp) {
			s.extTokenHash = hash
			s.extExpires = exp
		}
	}
}

func (s *Server) setExtensionCredential(origin, token string) time.Time {
	expires := time.Now().Add(extTokenTTL)
	s.extMu.Lock()
	s.pairedExtOrigin = origin
	s.extTokenHash = hashToken(token)
	s.extExpires = expires
	s.extMu.Unlock()
	_ = s.vault.SetMeta(metaExtOrigin, origin)
	_ = s.vault.SetMeta(metaExtTokenHash, hashToken(token))
	_ = s.vault.SetMeta(metaExtExpires, expires.UTC().Format(time.RFC3339))
	return expires
}

func (s *Server) clearExtensionCredential() {
	s.extMu.Lock()
	s.pairedExtOrigin = s.envExtOrigin
	s.extTokenHash = ""
	s.extExpires = time.Time{}
	s.pairCode = ""
	s.pairCodeExpires = time.Time{}
	s.extMu.Unlock()
	_ = s.vault.DeleteMeta(metaExtTokenHash)
	_ = s.vault.DeleteMeta(metaExtExpires)
	if s.envExtOrigin == "" {
		_ = s.vault.DeleteMeta(metaExtOrigin)
	}
}

func (s *Server) extensionTokenValid(token string) bool {
	s.extMu.RLock()
	hash := s.extTokenHash
	exp := s.extExpires
	paired := s.pairedExtOrigin
	s.extMu.RUnlock()
	if token == "" || hash == "" || paired == "" || time.Now().After(exp) {
		return false
	}
	return secureEqual(hashToken(token), hash)
}

// checkExtensionAuth valida o token escopado da extensão e, quando o Chrome
// envia Origin, exige exatamente a origem pareada. Origin ausente é aceito
// apenas com prova de pareamento (o token), nunca como bearer de cofre.
func (s *Server) checkExtensionAuth(r *http.Request) (bool, int, string) {
	s.extMu.RLock()
	paired := s.pairedExtOrigin
	s.extMu.RUnlock()
	if paired == "" {
		return false, http.StatusUnauthorized, "extensão não pareada"
	}
	if origin := r.Header.Get("Origin"); origin != "" && normalizeExtensionOrigin(origin) != paired {
		return false, http.StatusForbidden, "origem da extensão não permitida"
	}
	if !s.extensionTokenValid(bearer(r)) {
		return false, http.StatusUnauthorized, "credencial da extensão inválida ou expirada"
	}
	return true, 0, ""
}

func (s *Server) requireExtension(w http.ResponseWriter, r *http.Request) bool {
	ok, status, msg := s.checkExtensionAuth(r)
	if !ok {
		writeErr(w, status, msg)
		return false
	}
	return true
}

func (s *Server) handleExtensionPairCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireDashboardMutation(w, r) {
		return
	}
	code := randomPairCode()
	s.extMu.Lock()
	s.pairCode = code
	s.pairCodeExpires = time.Now().Add(pairCodeTTL)
	s.pairAttempts = 0
	exp := s.pairCodeExpires
	s.extMu.Unlock()
	s.audit("dashboard", "extension.pair_code", r.Header.Get("Origin"), "", 0, "")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"code":      code,
		"expiresAt": exp.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleExtensionPair(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	origin := normalizeExtensionOrigin(r.Header.Get("Origin"))
	if origin == "" {
		writeErr(w, http.StatusForbidden, "Origin de extensão obrigatório")
		return
	}
	s.extMu.RLock()
	paired := s.pairedExtOrigin
	envOrigin := s.envExtOrigin
	s.extMu.RUnlock()
	if envOrigin != "" && origin != envOrigin {
		writeErr(w, http.StatusForbidden, "extensão não permitida por LOCALPASS_EXTENSION_ID")
		return
	}
	if paired != "" && origin != paired {
		writeErr(w, http.StatusForbidden, "já existe outra extensão pareada; revogue antes de parear")
		return
	}

	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	s.extMu.RLock()
	code := s.pairCode
	exp := s.pairCodeExpires
	attempts := s.pairAttempts
	s.extMu.RUnlock()
	if code == "" || time.Now().After(exp) || attempts >= 10 || !secureEqual(strings.TrimSpace(req.Code), code) {
		s.extMu.Lock()
		s.pairAttempts++
		if s.pairAttempts >= 10 {
			s.pairCode = ""
			s.pairCodeExpires = time.Time{}
		}
		s.extMu.Unlock()
		writeErr(w, http.StatusUnauthorized, "código de pareamento inválido ou expirado")
		return
	}

	s.extMu.Lock()
	s.pairCode = ""
	s.pairCodeExpires = time.Time{}
	s.pairAttempts = 0
	s.extMu.Unlock()

	token := randomToken()
	expires := s.setExtensionCredential(origin, token)
	s.audit("extension", "extension.pair", origin, "", 0, "")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token":     token,
		"origin":    origin,
		"expiresAt": expires.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleExtensionRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireDashboardMutation(w, r) {
		return
	}
	s.clearExtensionCredential()
	s.audit("dashboard", "extension.revoke", r.Header.Get("Origin"), "", 0, "")
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

func (s *Server) handleExtensionStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"paired":   true,
		"unlocked": s.vault.IsUnlocked(),
	})
}

func (s *Server) handleExtensionUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}

	s.limiter.mu.Lock()
	if time.Now().Before(s.limiter.lockedUntil) {
		remaining := int(s.limiter.lockedUntil.Sub(time.Now()).Seconds()) + 1
		s.limiter.mu.Unlock()
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("Muitas tentativas incorretas. Tente novamente em %d segundos.", remaining))
		return
	}
	s.limiter.mu.Unlock()

	var req passwordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	if err := s.vault.Unlock(req.Password); err != nil {
		s.limiter.mu.Lock()
		s.limiter.failures++
		if s.limiter.failures >= 5 {
			s.limiter.lockedUntil = time.Now().Add(30 * time.Second)
			s.limiter.failures = 0
		}
		s.limiter.mu.Unlock()
		writeErr(w, http.StatusUnauthorized, "senha mestra incorreta")
		return
	}
	s.limiter.mu.Lock()
	s.limiter.failures = 0
	s.limiter.lockedUntil = time.Time{}
	s.limiter.mu.Unlock()

	s.extMu.RLock()
	origin := s.pairedExtOrigin
	s.extMu.RUnlock()
	token := randomToken()
	expires := s.setExtensionCredential(origin, token)
	s.touchActivity()
	s.audit("extension", "extension.unlock", origin, "", 0, "")
	// A extensão recebe somente a credencial escopada, nunca o token do dashboard.
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token":     token,
		"expiresAt": expires.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleExtensionLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}
	s.vault.Lock()
	s.clearToken()
	s.audit("extension", "extension.lock", "", "", 0, "")
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

func (s *Server) handleExtensionMatch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}
	if !s.vault.IsUnlocked() {
		writeErr(w, http.StatusLocked, "cofre bloqueado")
		return
	}
	origin := r.URL.Query().Get("origin")
	if origin == "" {
		writeErr(w, http.StatusBadRequest, "parâmetro origin obrigatório (atualize a extensão)")
		return
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		writeErr(w, http.StatusBadRequest, "origem inválida")
		return
	}
	// HTTPS-only: não anunciar credenciais em páginas HTTP.
	if u.Scheme != "https" {
		writeJSON(w, http.StatusOK, []extensionCredential{})
		return
	}
	host := domainHostFromURL(origin)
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

func (s *Server) itemMatchesOrigin(item *vault.Item, originHost string) bool {
	switch item.Type {
	case vault.TypeSite:
		if item.Site == nil {
			return false
		}
		return domainHostForSite(item.Site) == originHost
	case vault.TypePassword:
		if item.Password == nil {
			return false
		}
		return domainHostFromURL(item.Password.URL) == originHost
	}
	return false
}

func (s *Server) handleExtensionFill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}
	if !s.vault.IsUnlocked() {
		writeErr(w, http.StatusLocked, "cofre bloqueado")
		return
	}

	var req struct {
		ItemID       string `json:"itemId"`
		AccountIndex int    `json:"accountIndex"`
		Origin       string `json:"origin"`
		TabID        int    `json:"tabId"`
		FrameID      int    `json:"frameId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	origin := normalizeWebOrigin(req.Origin)
	if origin == "" {
		writeErr(w, http.StatusBadRequest, "origem inválida")
		return
	}
	if !strings.HasPrefix(origin, "https://") {
		writeErr(w, http.StatusForbidden, "preenchimento bloqueado em páginas HTTP")
		return
	}
	originHost := domainHostFromURL(origin)
	if originHost == "" {
		writeErr(w, http.StatusBadRequest, "origem inválida")
		return
	}
	item, err := s.vault.Get(req.ItemID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "item não encontrado")
		return
	}
	if !s.itemMatchesOrigin(item, originHost) {
		writeErr(w, http.StatusForbidden, "item não pertence à origem da aba")
		return
	}
	if err := checkAccountIndex(item, req.AccountIndex); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	grantID := randomToken()
	expires := time.Now().Add(s.fillGrantTTL)
	s.fillMu.Lock()
	s.cleanupGrantsLocked()
	s.fillGrants[grantID] = &fillGrant{
		Origin:       origin,
		TabID:        req.TabID,
		FrameID:      req.FrameID,
		ItemID:       req.ItemID,
		AccountIndex: req.AccountIndex,
		ExpiresAt:    expires,
	}
	s.fillMu.Unlock()

	s.audit("extension", "fill.request", origin, req.ItemID, req.AccountIndex,
		fmt.Sprintf("tab=%d frame=%d", req.TabID, req.FrameID))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"grantId":   grantID,
		"expiresAt": expires.UTC().Format(time.RFC3339),
	})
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

func (s *Server) handleExtensionFillRedeem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}
	if !s.vault.IsUnlocked() {
		writeErr(w, http.StatusLocked, "cofre bloqueado")
		return
	}

	var req struct {
		GrantID string `json:"grantId"`
		Origin  string `json:"origin"`
		TabID   int    `json:"tabId"`
		FrameID int    `json:"frameId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	origin := normalizeWebOrigin(req.Origin)

	now := time.Now()
	s.fillMu.Lock()
	s.cleanupGrantsLocked()
	if usedAt, ok := s.usedGrants[req.GrantID]; ok && now.Before(usedAt) {
		s.fillMu.Unlock()
		s.audit("extension", "fill.replay", origin, "", 0, "")
		writeErr(w, http.StatusConflict, "grant já utilizado")
		return
	}
	grant, ok := s.fillGrants[req.GrantID]
	if !ok || now.After(grant.ExpiresAt) {
		if ok {
			delete(s.fillGrants, req.GrantID)
		}
		s.fillMu.Unlock()
		writeErr(w, http.StatusUnauthorized, "grant inválido ou expirado")
		return
	}
	if grant.Origin != origin || grant.TabID != req.TabID || grant.FrameID != req.FrameID {
		s.fillMu.Unlock()
		s.audit("extension", "fill.binding_denied", origin, grant.ItemID, grant.AccountIndex, "")
		writeErr(w, http.StatusForbidden, "grant não pertence a esta origem/aba/frame")
		return
	}
	// Uso único: consome antes de entregar o segredo.
	delete(s.fillGrants, req.GrantID)
	s.usedGrants[req.GrantID] = now.Add(s.fillGrantTTL * 2)
	s.fillMu.Unlock()

	item, err := s.vault.Get(grant.ItemID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "item não encontrado")
		return
	}
	username, password, totpSecret, err := extractCredential(item, grant.AccountIndex)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	code := ""
	remaining := 0
	if totpSecret != "" {
		if c, rem, err := totp.Generate(totpSecret, time.Now()); err == nil {
			code, remaining = c, rem
		}
	}
	s.touchActivity()
	s.audit("extension", "fill.redeem", origin, grant.ItemID, grant.AccountIndex,
		fmt.Sprintf("tab=%d frame=%d", grant.TabID, grant.FrameID))
	// O segredo vai somente para o background da extensão, nunca para o content script.
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"itemId":        grant.ItemID,
		"accountIndex":  grant.AccountIndex,
		"username":      username,
		"password":      password,
		"totpCode":      code,
		"totpRemaining": remaining,
	})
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

func (s *Server) handleExtensionSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireExtension(w, r) {
		return
	}
	if !s.vault.IsUnlocked() {
		writeErr(w, http.StatusLocked, "cofre bloqueado")
		return
	}

	var req struct {
		Origin   string `json:"origin"`
		URL      string `json:"url"`
		Username string `json:"username"`
		Password string `json:"password"`
		Label    string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	origin := normalizeWebOrigin(req.Origin)
	if origin == "" || !strings.HasPrefix(origin, "https://") {
		writeErr(w, http.StatusForbidden, "salvar só é permitido em páginas HTTPS")
		return
	}
	host := domainHostFromURL(origin)
	pageURL := strings.TrimSpace(req.URL)
	if pageURL == "" {
		pageURL = origin
	}
	if domainHostFromURL(pageURL) != host {
		writeErr(w, http.StatusBadRequest, "URL incoerente com a origem da aba")
		return
	}
	username := strings.TrimSpace(req.Username)
	password := strings.TrimSpace(req.Password)
	if password == "" {
		writeErr(w, http.StatusBadRequest, "senha obrigatória")
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = username
		if label == "" {
			label = host
		}
	}
	item, err := s.vault.UpsertSiteAccount(host, pageURL, username, password, label)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.touchActivity()
	s.audit("extension", "item.save", origin, item.ID, 0, "")
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "itemId": item.ID})
}

func (s *Server) handleExtensionConnectDeprecated(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusGone, "fluxo antigo removido; gere um código de pareamento no dashboard")
}

func (s *Server) handleExtensionTOTPDeprecated(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusGone, "o código 2FA agora é entregue apenas no preenchimento autorizado")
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
			siteHost := domainHostForSite(item.Site)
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
					HasTOTP:      strings.TrimSpace(acc.TOTP) != "",
				})
			}
		case vault.TypePassword:
			if item.Password == nil {
				continue
			}
			if domainHostFromURL(item.Password.URL) != host {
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
