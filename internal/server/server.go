package server

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/joaosantiago/localpass/internal/import/bitwarden"
	"github.com/joaosantiago/localpass/internal/totp"
	"github.com/joaosantiago/localpass/internal/vault"
)

//go:embed static/*
var staticFS embed.FS

type unlockLimiter struct {
	mu          sync.Mutex
	failures    int
	lockedUntil time.Time
}

type Server struct {
	vault             *vault.Vault
	token             string
	extToken          string
	tokenMu           sync.RWMutex
	limiter           unlockLimiter
	inactivityTimeout time.Duration
	lastActivity      time.Time
	activityMu        sync.Mutex
	stopAutoLock      chan struct{}
}

func New(v *vault.Vault) *Server {
	s := &Server{
		vault:             v,
		inactivityTimeout: 15 * time.Minute,
		lastActivity:      time.Now(),
		stopAutoLock:      make(chan struct{}),
	}
	go s.autoLockLoop()
	return s
}

func (s *Server) Close() {
	select {
	case <-s.stopAutoLock:
	default:
		close(s.stopAutoLock)
	}
}

func (s *Server) SetInactivityTimeout(d time.Duration) {
	s.activityMu.Lock()
	s.inactivityTimeout = d
	s.activityMu.Unlock()
}

func (s *Server) touchActivity() {
	s.activityMu.Lock()
	s.lastActivity = time.Now()
	s.activityMu.Unlock()
}

func (s *Server) autoLockLoop() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopAutoLock:
			return
		case <-ticker.C:
			s.activityMu.Lock()
			timeout := s.inactivityTimeout
			last := s.lastActivity
			s.activityMu.Unlock()

			if timeout > 0 && s.vault.IsUnlocked() && time.Since(last) >= timeout {
				s.vault.Lock()
				s.clearToken()
			}
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(staticFS, "static")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/vault/create", s.handleCreate)
	mux.HandleFunc("/api/vault/unlock", s.handleUnlock)
	mux.HandleFunc("/api/vault/lock", s.handleLock)
	mux.HandleFunc("/api/items", s.handleItems)
	mux.HandleFunc("/api/items/", s.handleItemByID)
	mux.HandleFunc("/api/import/bitwarden", s.handleImportBitwarden)
	mux.HandleFunc("/api/vault/merge-by-domain", s.handleMergeByDomain)
	mux.HandleFunc("/api/vault/dedup", s.handleDedup)
	mux.HandleFunc("/api/autostart", s.handleAutostart)
	mux.HandleFunc("/api/extension/status", s.handleExtensionStatus)
	mux.HandleFunc("/api/extension/connect", s.handleExtensionConnect)
	mux.HandleFunc("/api/extension/match", s.handleExtensionMatch)
	mux.HandleFunc("/api/extension/totp", s.handleExtensionTOTP)
	mux.HandleFunc("/api/extension/save", s.handleExtensionSave)
	return s.withSecurity(mux)
}

func isAllowedHost(host string) bool {
	if host == "" {
		return false
	}
	h := host
	if strings.Contains(h, ":") {
		var err error
		h, _, err = net.SplitHostPort(host)
		if err != nil {
			h = host
		}
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func isAllowedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	if strings.HasPrefix(origin, "chrome-extension://") ||
		strings.HasPrefix(origin, "extension://") ||
		strings.HasPrefix(origin, "moz-extension://") ||
		strings.HasPrefix(origin, "safari-web-extension://") {
		return true
	}
	u, err := url.Parse(origin)
	if err == nil {
		h := u.Hostname()
		if h == "127.0.0.1" || h == "localhost" || h == "::1" {
			return true
		}
	}
	return false
}

func (s *Server) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Proteção contra DNS Rebinding: rejeitar Host não local
		if !isAllowedHost(r.Host) {
			writeErr(w, http.StatusBadRequest, "Host não permitido")
			return
		}

		origin := r.Header.Get("Origin")
		allowedOrigin := isAllowedOrigin(origin)

		// Se a requisição veio de um site externo não autorizado tentando acessar a API local
		if origin != "" && !allowedOrigin {
			writeErr(w, http.StatusForbidden, "Origem não permitida")
			return
		}

		// Configuração de CORS apenas para origens permitidas (extensão do navegador e UI local)
		if origin != "" && allowedOrigin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				w.Header().Set("Access-Control-Allow-Private-Network", "true")
			}
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) issueToken() string {
	s.tokenMu.Lock()
	s.token = randomToken()
	t := s.token
	s.tokenMu.Unlock()
	return t
}

func (s *Server) clearToken() {
	s.tokenMu.Lock()
	s.token = ""
	s.extToken = ""
	s.tokenMu.Unlock()
}

func (s *Server) authorized(r *http.Request) bool {
	s.tokenMu.RLock()
	want := s.token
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

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return hex.EncodeToString([]byte("fallback-localpass-token"))
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"exists":   s.vault.Initialized(),
		"unlocked": s.vault.IsUnlocked(),
		"path":     s.vault.Path(),
	})
}

type passwordReq struct {
	Password string `json:"password"`
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req passwordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	if err := s.vault.Create(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.touchActivity()
	tok := s.issueToken()
	writeJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Proteção contra ataques de força bruta / dicionário
	s.limiter.mu.Lock()
	now := time.Now()
	if now.Before(s.limiter.lockedUntil) {
		remaining := int(s.limiter.lockedUntil.Sub(now).Seconds()) + 1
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
		delay := time.Duration(0)
		switch {
		case s.limiter.failures >= 10:
			s.limiter.lockedUntil = time.Now().Add(60 * time.Second)
		case s.limiter.failures >= 5:
			s.limiter.lockedUntil = time.Now().Add(30 * time.Second)
		case s.limiter.failures >= 3:
			delay = time.Duration(s.limiter.failures-2) * time.Second
		}
		s.limiter.mu.Unlock()

		if delay > 0 {
			time.Sleep(delay)
		}
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}

	s.limiter.mu.Lock()
	s.limiter.failures = 0
	s.limiter.lockedUntil = time.Time{}
	s.limiter.mu.Unlock()

	s.touchActivity()
	tok := s.issueToken()
	writeJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	s.vault.Lock()
	s.clearToken()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

func (s *Server) handleItems(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !s.authorized(r) {
			writeErr(w, http.StatusUnauthorized, "não autorizado")
			return
		}
		q := r.URL.Query().Get("q")
		items, err := s.vault.List(q)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if items == nil {
			items = []vault.ItemSummary{}
		}
		writeJSON(w, http.StatusOK, items)
	case http.MethodPost:
		if !s.authorized(r) {
			writeErr(w, http.StatusUnauthorized, "não autorizado")
			return
		}
		var item vault.Item
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeErr(w, http.StatusBadRequest, "JSON inválido")
			return
		}
		if err := s.vault.Save(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, item)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleItemByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/items/")
	if id == "" {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if idx := strings.Index(id, "/code"); idx >= 0 {
		itemID := id[:idx]
		accountIdx := 0
		rest := strings.TrimPrefix(id[idx:], "/code")
		if rest != "" {
			rest = strings.TrimPrefix(rest, "/")
			if rest != "" {
				var n int
				if _, err := fmt.Sscanf(rest, "%d", &n); err == nil {
					accountIdx = n
				}
			}
		}
		s.handleTOTPCode(w, r, itemID, accountIdx)
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	switch r.Method {
	case http.MethodGet:
		item, err := s.vault.Get(id)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, item)
	case http.MethodPut:
		var item vault.Item
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeErr(w, http.StatusBadRequest, "JSON inválido")
			return
		}
		item.ID = id
		if err := s.vault.Save(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, item)
	case http.MethodDelete:
		if err := s.vault.Delete(id); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTOTPCode(w http.ResponseWriter, r *http.Request, id string, accountIndex int) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	item, err := s.vault.Get(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	secret := ""
	switch item.Type {
	case vault.TypeTOTP:
		if item.TOTP == nil {
			writeErr(w, http.StatusBadRequest, "não é um item 2FA")
			return
		}
		secret = item.TOTP.Secret
	case vault.TypeSite:
		if item.Site == nil || accountIndex < 0 || accountIndex >= len(item.Site.Accounts) {
			writeErr(w, http.StatusBadRequest, "conta inválida")
			return
		}
		secret = item.Site.Accounts[accountIndex].TOTP
		if secret == "" {
			writeErr(w, http.StatusBadRequest, "conta sem 2FA")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "não é um item 2FA")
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

const maxImportBytes = 32 << 20

func (s *Server) handleImportBitwarden(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxImportBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "não foi possível ler o corpo")
		return
	}
	if len(body) > maxImportBytes {
		writeErr(w, http.StatusBadRequest, "arquivo muito grande (máx. 32 MB)")
		return
	}
	items, parsed, err := bitwarden.Parse(body)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved := 0
	for _, item := range items {
		var err error
		if item.Type == vault.TypeSite {
			err = s.vault.SaveSite(&item)
		} else {
			err = s.vault.Save(&item)
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"saved":        saved,
		"sites":        parsed.Sites,
		"accounts":     parsed.Accounts,
		"notes":        parsed.Notes,
		"skipped":      parsed.Skipped,
		"duplicates":   parsed.Duplicates,
		"skippedTypes": parsed.SkippedTypes,
	})
}

func (s *Server) handleMergeByDomain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	res, err := s.vault.MergeByDomain()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDedup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	res, err := s.vault.DedupSites()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
