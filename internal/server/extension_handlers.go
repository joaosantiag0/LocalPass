package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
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
	origin, err := s.vault.GetMeta(metaExtOrigin)
	if err != nil && err != sql.ErrNoRows {
		log.Printf("localpass: ler origem da extensão: %v", err)
	}
	hash, _ := s.vault.GetMeta(metaExtTokenHash)
	expiresStr, _ := s.vault.GetMeta(metaExtExpires)

	persistedOrigin := normalizeExtensionOrigin(origin)
	if s.envExtOrigin != "" {
		s.pairedExtOrigin = s.envExtOrigin
		if persistedOrigin != s.envExtOrigin {
			hash = ""
			expiresStr = ""
			if err := s.vault.DeleteMetaMany([]string{metaExtTokenHash, metaExtExpires}); err != nil {
				log.Printf("localpass: limpar credencial antiga da extensão: %v", err)
			}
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

// setExtensionCredential persiste memória+banco sob o mesmo lock e propaga
// erros. Se a gravação falhar, nenhum estado em memória é alterado.
func (s *Server) setExtensionCredential(origin, token string) (time.Time, error) {
	expires := time.Now().Add(extTokenTTL)
	hash := hashToken(token)
	s.extMu.Lock()
	defer s.extMu.Unlock()
	if err := s.vault.SetMetaMany(map[string]string{
		metaExtOrigin:    origin,
		metaExtTokenHash: hash,
		metaExtExpires:   expires.UTC().Format(time.RFC3339),
	}); err != nil {
		return time.Time{}, err
	}
	s.pairedExtOrigin = origin
	s.extTokenHash = hash
	s.extExpires = expires
	return expires, nil
}

// clearExtensionCredential só altera a memória depois que o banco confirmou a
// remoção. Em falha, o pareamento continua válido e o handler responde erro.
func (s *Server) clearExtensionCredential() error {
	s.extMu.Lock()
	defer s.extMu.Unlock()
	keys := []string{metaExtTokenHash, metaExtExpires}
	if s.envExtOrigin == "" {
		keys = append(keys, metaExtOrigin)
	}
	if err := s.vault.DeleteMetaMany(keys); err != nil {
		return err
	}
	s.pairedExtOrigin = s.envExtOrigin
	s.extTokenHash = ""
	s.extExpires = time.Time{}
	s.pairCode = ""
	s.pairCodeExpires = time.Time{}
	s.pairAttempts = 0
	return nil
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
	if !s.requireStepUp(w, r) {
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
	// Compara e consome o código na mesma seção crítica (compare-and-clear):
	// duas requisições paralelas com o mesmo código não podem parear duas vezes.
	s.extMu.Lock()
	now := time.Now()
	valid := s.pairCode != "" && !now.After(s.pairCodeExpires) &&
		s.pairAttempts < maxPairAttempts &&
		secureEqual(strings.TrimSpace(req.Code), s.pairCode)
	if !valid {
		s.pairAttempts++
		if s.pairAttempts >= maxPairAttempts {
			s.pairCode = ""
			s.pairCodeExpires = time.Time{}
		}
		s.extMu.Unlock()
		writeErr(w, http.StatusUnauthorized, "código de pareamento inválido ou expirado")
		return
	}
	s.pairCode = ""
	s.pairCodeExpires = time.Time{}
	s.pairAttempts = 0
	s.extMu.Unlock()

	token := randomToken()
	expires, err := s.setExtensionCredential(origin, token)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "não foi possível salvar o pareamento")
		return
	}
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
	// Revogação é defensiva (não exige step-up), mas só confirma sucesso
	// depois que o banco removeu a credencial.
	if err := s.clearExtensionCredential(); err != nil {
		writeErr(w, http.StatusInternalServerError, "não foi possível revogar o pareamento; tente novamente")
		return
	}
	s.clearFillGrants()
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

	if remaining, ok := s.limiter.begin(time.Now(), maxStepUpTries); !ok {
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("Muitas tentativas incorretas. Tente novamente em %d segundos.", remaining))
		return
	}

	var req passwordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.limiter.abort()
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	if err := s.vault.Unlock(req.Password); err != nil {
		s.limiter.failSimple(time.Now(), maxStepUpTries)
		writeErr(w, http.StatusUnauthorized, "senha mestra incorreta")
		return
	}
	s.limiter.success()

	s.extMu.RLock()
	origin := s.pairedExtOrigin
	s.extMu.RUnlock()
	token := randomToken()
	expires, err := s.setExtensionCredential(origin, token)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "não foi possível renovar a credencial da extensão")
		return
	}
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
	s.clearEphemeralState()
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
	creds, err := s.matchCredentials(origin)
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
	if req.TabID < 0 || req.FrameID < 0 {
		writeErr(w, http.StatusBadRequest, "tabId/frameId inválidos")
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
	if !s.itemMatchesOrigin(item, origin) {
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
	if len(s.fillGrants) >= maxActiveGrants {
		s.fillMu.Unlock()
		writeErr(w, http.StatusTooManyRequests, "muitos grants ativos; aguarde alguns segundos")
		return
	}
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
	// P0: a extensão é somente leitura/preenchimento. Novos logins e edições
	// acontecem no dashboard, com step-up. Mantemos a rota para devolver um
	// erro explícito a extensões antigas em vez de aceitar escrita sem contexto.
	writeErr(w, http.StatusGone, "salvar pela extensão foi removido; use o dashboard")
}

func (s *Server) handleExtensionConnectDeprecated(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusGone, "fluxo antigo removido; gere um código de pareamento no dashboard")
}

func (s *Server) handleExtensionTOTPDeprecated(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusGone, "o código 2FA agora é entregue apenas no preenchimento autorizado")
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
