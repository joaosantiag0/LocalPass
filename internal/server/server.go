package server

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/joaosantiago/localpass/internal/import/bitwarden"
	"github.com/joaosantiago/localpass/internal/totp"
	"github.com/joaosantiago/localpass/internal/vault"
)

//go:embed static/*
var staticFS embed.FS

const (
	stepUpTTL       = 5 * time.Minute
	pairCodeTTL     = 2 * time.Minute
	extTokenTTL     = 7 * 24 * time.Hour
	defaultFillTTL  = 45 * time.Second
	maxRequestBody  = 1 << 20  // 1 MiB para rotas normais
	maxImportBytes  = 32 << 20 // export do Bitwarden
	maxActiveGrants = 32
	maxUnlockTries  = 10
	maxStepUpTries  = 5
	maxPairAttempts = 10
)

type unlockLimiter struct {
	mu          sync.Mutex
	failures    int
	pending     int
	lockedUntil time.Time
}

// begin reserva uma tentativa sob o lock antes de comparar/derivar a senha.
// Requisições paralelas não conseguem furar o limite ao passarem todas pela
// checagem antes de qualquer falha ser registrada.
func (l *unlockLimiter) begin(now time.Time, max int) (int, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.lockedUntil) {
		return int(l.lockedUntil.Sub(now).Seconds()) + 1, false
	}
	if l.failures+l.pending >= max {
		return 1, false
	}
	l.pending++
	return 0, true
}

// abort libera a reserva sem contar tentativa nem resetar o histórico
// (usado quando o corpo da requisição é inválido). Sem isso, um atacante
// poderia alternar JSON inválido com senhas erradas para zerar o limiter.
func (l *unlockLimiter) abort() {
	l.mu.Lock()
	l.pending--
	if l.pending < 0 {
		l.pending = 0
	}
	l.mu.Unlock()
}

func (l *unlockLimiter) success() {
	l.mu.Lock()
	l.pending--
	if l.pending < 0 {
		l.pending = 0
	}
	l.failures = 0
	l.lockedUntil = time.Time{}
	l.mu.Unlock()
}

// failUnlock aplica os degraus do unlock do dashboard e devolve o atraso
// artificial a aplicar antes de responder.
func (l *unlockLimiter) failUnlock(now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending--
	if l.pending < 0 {
		l.pending = 0
	}
	l.failures++
	delay := time.Duration(0)
	switch {
	case l.failures >= maxUnlockTries:
		l.lockedUntil = now.Add(60 * time.Second)
		l.failures = 0
	case l.failures >= 5:
		l.lockedUntil = now.Add(30 * time.Second)
		l.failures = 0
	case l.failures >= 3:
		delay = time.Duration(l.failures-2) * time.Second
	}
	return delay
}

// failSimple registra uma falha de step-up/unlock da extensão.
func (l *unlockLimiter) failSimple(now time.Time, threshold int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending--
	if l.pending < 0 {
		l.pending = 0
	}
	l.failures++
	if l.failures >= threshold {
		l.lockedUntil = now.Add(30 * time.Second)
		l.failures = 0
	}
}

type Server struct {
	vault             *vault.Vault
	token             string
	stepUpToken       string
	stepUpExpires     time.Time
	tokenMu           sync.RWMutex
	limiter           unlockLimiter
	stepUpLimiter     unlockLimiter
	inactivityTimeout time.Duration
	lastActivity      time.Time
	activityMu        sync.Mutex
	stopAutoLock      chan struct{}

	// Pareamento por dispositivo (Native Messaging). O código é gerado no
	// dashboard; as credenciais vivem em vault.devices.
	envExtOrigin    string
	pairCode        string
	pairCodeExpires time.Time
	pairAttempts    int
	extMu           sync.RWMutex

	// Geração de autenticação/credencial. Incrementada em lock/revogação para
	// que unlock/pair em voo não ressuscite uma sessão ou grant antigo.
	authGenMu sync.Mutex
	authGen   uint64

	// Grants de preenchimento de uso único.
	fillGrantTTL time.Duration
	fillMu       sync.Mutex
	fillGrants   map[string]*fillGrant
	usedGrants   map[string]time.Time

	auditMu      sync.Mutex
	auditEntries []AuditEntry

	// Hooks determinísticos de teste para interleavings de geração. Nil em
	// produção; protegidos pelo mutex para o -race.
	testHookMu          sync.Mutex
	testAfterUnlock     func()
	testAfterPairCreate func()
}

func (s *Server) runAfterUnlock() {
	s.testHookMu.Lock()
	hook := s.testAfterUnlock
	s.testHookMu.Unlock()
	if hook != nil {
		hook()
	}
}

func (s *Server) runAfterPairCreate() {
	s.testHookMu.Lock()
	hook := s.testAfterPairCreate
	s.testHookMu.Unlock()
	if hook != nil {
		hook()
	}
}

func New(v *vault.Vault) *Server {
	s := &Server{
		vault:             v,
		inactivityTimeout: 15 * time.Minute,
		lastActivity:      time.Now(),
		stopAutoLock:      make(chan struct{}),
		fillGrantTTL:      defaultFillTTL,
		fillGrants:        make(map[string]*fillGrant),
		usedGrants:        make(map[string]time.Time),
		authGen:           1,
	}
	if env := os.Getenv("LOCALPASS_EXTENSION_ID"); strings.TrimSpace(env) != "" {
		if origin := normalizeExtensionOrigin(env); origin != "" {
			s.envExtOrigin = origin
		} else {
			log.Printf("LOCALPASS_EXTENSION_ID inválido (esperado ID de 32 caracteres ou chrome-extension://<id>/): %q", env)
		}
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

// touchActivity registra presença do usuário. Só deve ser chamado em ações
// explícitas (unlock, fill, save, mutações do dashboard), nunca em match/status/badge.
func (s *Server) touchActivity() {
	s.activityMu.Lock()
	s.lastActivity = time.Now()
	s.activityMu.Unlock()
}

// resumeLockThreshold detecta que o processo ficou suspenso (sleep do macOS):
// um ticker de 100 ms que só chega 30 s depois significa que a máquina dormiu
// ou o processo foi congelado. Bloquear nesse caso é a escolha segura.
const resumeLockThreshold = 30 * time.Second

func (s *Server) autoLockLoop() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	lastTick := time.Now()
	for {
		select {
		case <-s.stopAutoLock:
			return
		case now := <-ticker.C:
			jumped := now.Sub(lastTick)
			lastTick = now

			s.activityMu.Lock()
			timeout := s.inactivityTimeout
			last := s.lastActivity
			s.activityMu.Unlock()

			if !s.vault.IsUnlocked() {
				continue
			}
			// Sleep/suspensão: não espera o timeout de inatividade.
			if jumped > resumeLockThreshold {
				s.vault.Lock()
				s.clearToken()
				s.clearEphemeralState()
				continue
			}
			if timeout > 0 && time.Since(last) >= timeout {
				s.vault.Lock()
				s.clearToken()
				s.clearEphemeralState()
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
	mux.HandleFunc("/api/vault/stepup", s.handleStepUp)
	mux.HandleFunc("/api/items", s.handleItems)
	mux.HandleFunc("/api/items/", s.handleItemByID)
	mux.HandleFunc("/api/import/bitwarden", s.handleImportBitwarden)
	mux.HandleFunc("/api/vault/merge-by-domain", s.handleMergeByDomain)
	mux.HandleFunc("/api/vault/dedup", s.handleDedup)
	mux.HandleFunc("/api/autostart", s.handleAutostart)
	mux.HandleFunc("/api/audit", s.handleAudit)
	// O caminho HTTP da extensão foi retirado no P1: a extensão fala apenas
	// pelo Native Messaging host (unix socket). Rotas antigas respondem 410.
	mux.HandleFunc("/api/extension/", s.handleExtensionHTTPGone)
	mux.HandleFunc("/api/devices", s.handleDevices)
	mux.HandleFunc("/api/devices/", s.handleDeviceByID)
	mux.HandleFunc("/api/devices/pair/code", s.handleDevicePairCode)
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

// normalizeExtensionOrigin validates a Chromium extension origin.
// Aceita também um ID puro (32 caracteres a-p) vindo de LOCALPASS_EXTENSION_ID.
func normalizeExtensionOrigin(raw string) string {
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
	if len(id) != 32 {
		return ""
	}
	for _, r := range id {
		if r < 'a' || r > 'p' {
			return ""
		}
	}
	return "chrome-extension://" + id
}

// isDashboardOrigin exige a origem exata do dashboard (mesmo Host da requisição).
func isDashboardOrigin(r *http.Request, origin string) bool {
	if origin == "" {
		return false
	}
	return strings.EqualFold(origin, "http://"+r.Host)
}

func (s *Server) withSecurity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Cabeçalhos de segurança em todas as respostas.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "+
				"base-uri 'none'; form-action 'self'; object-src 'none'")
		w.Header().Set("Cache-Control", "no-store")

		// Limite de corpo global; o import tem um teto próprio, maior.
		limit := int64(maxRequestBody)
		if r.URL.Path == "/api/import/bitwarden" {
			limit = maxImportBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)

		// Proteção contra DNS Rebinding: rejeitar Host não local.
		if !isAllowedHost(r.Host) {
			writeErr(w, http.StatusBadRequest, "Host não permitido")
			return
		}

		origin := r.Header.Get("Origin")
		allowed := origin == ""
		if origin != "" {
			// No P1 a extensão não usa HTTP. Só a origem exata do dashboard é
			// aceita (mesmo Host/porta da requisição).
			allowed = isDashboardOrigin(r, origin)
		}

		if origin != "" && !allowed {
			writeErr(w, http.StatusForbidden, "Origem não permitida")
			return
		}

		if origin != "" && allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-LocalPass-Step-Up, X-LocalPass-Client")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		}

		if r.Method == http.MethodOptions {
			if origin != "" && !allowed {
				writeErr(w, http.StatusForbidden, "Origem não permitida")
				return
			}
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
	s.stepUpToken = ""
	s.stepUpExpires = time.Time{}
	s.tokenMu.Unlock()
}

// invalidateGrantsAndGen invalida grants e incrementa a geração na mesma seção
// crítica. Assim um redeem não pode capturar a geração antiga entre o bump e a
// limpeza: ou ele termina antes do lock, ou não encontra o grant.
func (s *Server) invalidateGrantsAndGen() {
	s.fillMu.Lock()
	s.bumpAuthGen()
	s.fillGrants = make(map[string]*fillGrant)
	s.usedGrants = make(map[string]time.Time)
	s.fillMu.Unlock()
}

// clearPairCode invalida o código de pareamento pendente.
func (s *Server) clearPairCode() {
	s.extMu.Lock()
	s.pairCode = ""
	s.pairCodeExpires = time.Time{}
	s.pairAttempts = 0
	s.extMu.Unlock()
}

func (s *Server) clearEphemeralState() {
	s.invalidateGrantsAndGen()
	s.clearPairCode()
}

// bumpAuthGen invalida grants e operações em voo (unlock/pair) que capturaram
// uma geração anterior. Chamado em lock e em revogação de dispositivo.
func (s *Server) bumpAuthGen() {
	s.authGenMu.Lock()
	s.authGen++
	s.authGenMu.Unlock()
}

func (s *Server) currentAuthGen() uint64 {
	s.authGenMu.Lock()
	defer s.authGenMu.Unlock()
	return s.authGen
}

func secureEqual(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func bearer(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

// authorized verifica o token principal do dashboard sem renovar atividade.
func (s *Server) authorized(r *http.Request) bool {
	s.tokenMu.RLock()
	want := s.token
	s.tokenMu.RUnlock()
	return secureEqual(bearer(r), want)
}

// authKind mantém o vocabulário usado pelos testes/handlers; no P1 somente o
// token do dashboard autentica HTTP.
func (s *Server) authKind(r *http.Request) string {
	if s.authorized(r) {
		return "dashboard"
	}
	return ""
}

func (s *Server) requireDashboard(w http.ResponseWriter, r *http.Request) bool {
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return false
	}
	return true
}

// requireDashboardMutation exige token principal + origem exata do dashboard +
// header customizado (CSRF) e, opcionalmente, step-up.
func (s *Server) requireDashboardMutation(w http.ResponseWriter, r *http.Request) bool {
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return false
	}
	if !isDashboardOrigin(r, r.Header.Get("Origin")) {
		writeErr(w, http.StatusForbidden, "Origem do dashboard obrigatória")
		return false
	}
	if r.Header.Get("X-LocalPass-Client") != "dashboard" {
		writeErr(w, http.StatusForbidden, "requisição não identificada como dashboard")
		return false
	}
	return true
}

func (s *Server) requireStepUp(w http.ResponseWriter, r *http.Request) bool {
	s.tokenMu.RLock()
	want := s.stepUpToken
	exp := s.stepUpExpires
	s.tokenMu.RUnlock()
	if want == "" || time.Now().After(exp) || !secureEqual(r.Header.Get("X-LocalPass-Step-Up"), want) {
		writeErr(w, http.StatusForbidden, "step-up necessário: reautentique com a senha mestra")
		return false
	}
	return true
}

func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// Nunca cair para um token previsível.
		log.Fatalf("localpass: crypto/rand falhou: %v", err)
	}
	return hex.EncodeToString(b)
}

func randomPairCode() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("localpass: crypto/rand falhou: %v", err)
	}
	n := int(b[0])<<24 | int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	return fmt.Sprintf("%08d", n%100000000)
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
	resp := map[string]interface{}{
		"exists":   s.vault.Initialized(),
		"unlocked": s.vault.IsUnlocked(),
	}
	// Diagnóstico com caminho só para o dashboard autenticado.
	if s.authorized(r) {
		resp["path"] = s.vault.Path()
	}
	writeJSON(w, http.StatusOK, resp)
}

type passwordReq struct {
	Password string `json:"password"`
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !isDashboardOrigin(r, r.Header.Get("Origin")) || r.Header.Get("X-LocalPass-Client") != "dashboard" {
		writeErr(w, http.StatusForbidden, "criação só pelo dashboard local")
		return
	}
	var req passwordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	gen := s.currentAuthGen()
	if err := s.vault.Create(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.currentAuthGen() != gen {
		s.vault.Lock()
		s.clearToken()
		writeErr(w, http.StatusConflict, "o cofre foi bloqueado durante a criação; tente novamente")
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
	if !isDashboardOrigin(r, r.Header.Get("Origin")) || r.Header.Get("X-LocalPass-Client") != "dashboard" {
		writeErr(w, http.StatusForbidden, "desbloqueio só pelo dashboard local")
		return
	}

	// Proteção contra ataques de força bruta / dicionário: reserva a tentativa
	// antes de derivar a chave.
	if remaining, ok := s.limiter.begin(time.Now(), maxUnlockTries); !ok {
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("Muitas tentativas incorretas. Tente novamente em %d segundos.", remaining))
		return
	}

	var req passwordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.limiter.abort()
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}

	gen := s.currentAuthGen()
	if err := s.vault.Unlock(req.Password); err != nil {
		delay := s.limiter.failUnlock(time.Now())
		if delay > 0 {
			time.Sleep(delay)
		}
		writeErr(w, http.StatusUnauthorized, err.Error())
		return
	}

	if s.currentAuthGen() != gen {
		s.vault.Lock()
		s.clearToken()
		s.limiter.success()
		writeErr(w, http.StatusConflict, "o cofre foi bloqueado durante o desbloqueio; tente novamente")
		return
	}
	s.limiter.success()
	s.touchActivity()
	tok := s.issueToken()
	writeJSON(w, http.StatusOK, map[string]string{"token": tok})
}

func (s *Server) handleStepUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.authorized(r) {
		writeErr(w, http.StatusUnauthorized, "não autorizado")
		return
	}
	if !isDashboardOrigin(r, r.Header.Get("Origin")) || r.Header.Get("X-LocalPass-Client") != "dashboard" {
		writeErr(w, http.StatusForbidden, "step-up só pelo dashboard local")
		return
	}

	if _, ok := s.stepUpLimiter.begin(time.Now(), maxStepUpTries); !ok {
		writeErr(w, http.StatusTooManyRequests, "muitas tentativas de step-up; aguarde")
		return
	}

	var req passwordReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.stepUpLimiter.abort()
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	if err := s.vault.VerifyPassword(req.Password); err != nil {
		s.stepUpLimiter.failSimple(time.Now(), maxStepUpTries)
		writeErr(w, http.StatusUnauthorized, "senha mestra incorreta")
		return
	}
	s.stepUpLimiter.success()

	s.tokenMu.Lock()
	s.stepUpToken = randomToken()
	tok := s.stepUpToken
	s.stepUpExpires = time.Now().Add(stepUpTTL)
	exp := s.stepUpExpires
	s.tokenMu.Unlock()
	s.touchActivity()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"stepUpToken": tok,
		"expiresAt":   exp.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireDashboardMutation(w, r) {
		return
	}
	s.vault.Lock()
	s.clearToken()
	s.clearEphemeralState()
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}

func (s *Server) handleItems(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireDashboard(w, r) {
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
		if !s.requireDashboardMutation(w, r) {
			return
		}
		if !s.requireStepUp(w, r) {
			return
		}
		var item vault.Item
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeErr(w, http.StatusBadRequest, "JSON inválido")
			return
		}
		// POST é criação: o servidor gera o ID e nunca sobrescreve um item
		// existente (isso é papel do PUT, com CAS e confirmação de domínio).
		if item.ID != "" {
			if _, err := s.vault.Get(item.ID); err == nil {
				writeErr(w, http.StatusConflict, "id já existe; use PUT para atualizar")
				return
			}
			writeErr(w, http.StatusBadRequest, "id deve ser gerado pelo servidor")
			return
		}
		if err := validateItemForSave(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.vault.Save(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		s.touchActivity()
		s.audit("dashboard", "item.create", "", item.ID, 0, "")
		writeJSON(w, http.StatusOK, item)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type itemPutReq struct {
	vault.Item
	ConfirmDomain string `json:"confirmDomain"`
}

func (s *Server) handleItemByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/items/")
	if id == "" {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if idx := strings.Index(id, "/code"); idx >= 0 {
		if !s.requireDashboard(w, r) {
			return
		}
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

	switch r.Method {
	case http.MethodGet:
		if !s.requireDashboard(w, r) {
			return
		}
		item, err := s.vault.Get(id)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, item)
	case http.MethodPut:
		if !s.requireDashboardMutation(w, r) {
			return
		}
		if !s.requireStepUp(w, r) {
			return
		}
		s.handleItemPut(w, r, id)
	case http.MethodDelete:
		if !s.requireDashboardMutation(w, r) {
			return
		}
		if !s.requireStepUp(w, r) {
			return
		}
		existing, err := s.vault.Get(id)
		if err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		if err := s.vault.Delete(id); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
		s.touchActivity()
		s.audit("dashboard", "item.delete", r.Header.Get("Origin"), id, 0, existing.Title)
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleItemPut(w http.ResponseWriter, r *http.Request, id string) {
	existing, err := s.vault.Get(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}

	var req itemPutReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	item := req.Item
	item.ID = id

	if item.Type != existing.Type {
		writeErr(w, http.StatusBadRequest, "não é permitido trocar o tipo do item")
		return
	}
	// Versão otimista: exige updatedAt conhecido e igual ao atual, com
	// precisão total (nanossegundos).
	if item.UpdatedAt.IsZero() {
		writeErr(w, http.StatusBadRequest, "updatedAt obrigatório no PUT")
		return
	}
	if !item.UpdatedAt.Equal(existing.UpdatedAt) {
		writeErr(w, http.StatusConflict, "item alterado em outra janela; recarregue antes de salvar")
		return
	}

	if err := validateItemForSave(&item); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Mudança de domínio exige confirmação explícita A->B (além do step-up).
	// Vale para sites e para a URL de itens do tipo password.
	oldHost := ""
	newHost := ""
	switch {
	case item.Type == vault.TypeSite && item.Site != nil && existing.Site != nil:
		oldHost = domainHostForSite(existing.Site)
		newHost = domainHostForSite(item.Site)
	case item.Type == vault.TypePassword && item.Password != nil && existing.Password != nil:
		oldHost = domainHostFromURL(existing.Password.URL)
		newHost = domainHostFromURL(item.Password.URL)
		if oldHost == "" || newHost == "" {
			// Adicionar/remover URL não reaponta um item existente.
			oldHost, newHost = "", ""
		}
	}
	if oldHost != newHost {
		expected := oldHost + "->" + newHost
		if strings.TrimSpace(req.ConfirmDomain) != expected {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("mudança de domínio exige confirmação explícita (%s)", expected))
			return
		}
		s.audit("dashboard", "item.domain_change", r.Header.Get("Origin"), id, 0, expected)
	}

	if err := s.vault.Update(&item, existing.UpdatedAt); err != nil {
		if errors.Is(err, vault.ErrConflict) {
			writeErr(w, http.StatusConflict, "item alterado em outra janela; recarregue antes de salvar")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.touchActivity()
	s.audit("dashboard", "item.update", r.Header.Get("Origin"), id, 0, "")
	writeJSON(w, http.StatusOK, item)
}

// validateItemForSave normaliza URL/domínio e valida seeds TOTP antes de gravar.
func validateItemForSave(item *vault.Item) error {
	if item.Title == "" {
		return fmt.Errorf("título obrigatório")
	}
	switch item.Type {
	case vault.TypeSite:
		if item.Site == nil {
			return fmt.Errorf("dados do site ausentes")
		}
		if item.Site.URL != "" {
			u, err := normalizeHTTPURL(item.Site.URL)
			if err != nil {
				return err
			}
			item.Site.URL = u
		}
		host := strings.TrimSpace(item.Site.Domain)
		if host == "" && item.Site.URL != "" {
			host = domainHostFromURL(item.Site.URL)
		}
		if host != "" {
			normalized, err := normalizeHost(host)
			if err != nil {
				return err
			}
			host = normalized
		}
		if item.Site.URL != "" && host != "" {
			if fromURL := domainHostFromURL(item.Site.URL); fromURL != "" && fromURL != host {
				return fmt.Errorf("domínio %q incoerente com a URL %q", host, item.Site.URL)
			}
		}
		item.Site.Domain = host
		for i := range item.Site.Accounts {
			secret := strings.TrimSpace(item.Site.Accounts[i].TOTP)
			if secret == "" {
				continue
			}
			normalized, err := totp.NormalizeSecret(secret)
			if err != nil {
				return fmt.Errorf("conta %d: %w", i+1, err)
			}
			item.Site.Accounts[i].TOTP = normalized
		}
	case vault.TypePassword:
		if item.Password == nil {
			return fmt.Errorf("dados de senha ausentes")
		}
		if item.Password.URL != "" {
			u, err := normalizeHTTPURL(item.Password.URL)
			if err != nil {
				return err
			}
			item.Password.URL = u
		}
	case vault.TypeTOTP:
		if item.TOTP == nil {
			return fmt.Errorf("dados do 2FA ausentes")
		}
		secret := strings.TrimSpace(item.TOTP.Secret)
		if secret == "" {
			return fmt.Errorf("segredo TOTP obrigatório")
		}
		normalized, err := totp.NormalizeSecret(secret)
		if err != nil {
			return err
		}
		item.TOTP.Secret = normalized
	}
	return nil
}

func normalizeHTTPURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("URL inválida")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("URL deve usar http(s)")
	}
	if u.Host == "" {
		return "", fmt.Errorf("URL sem host")
	}
	return u.String(), nil
}

func normalizeHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	host := domainHostFromURL(raw)
	if host == "" {
		return "", fmt.Errorf("domínio inválido")
	}
	return host, nil
}

func domainHostFromURL(raw string) string {
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	return strings.TrimPrefix(h, "www.")
}

func domainHostForSite(site *vault.SitePayload) string {
	if site == nil {
		return ""
	}
	if host := strings.TrimSpace(site.Domain); host != "" {
		if normalized := domainHostFromURL(host); normalized != "" {
			return normalized
		}
		return strings.ToLower(host)
	}
	return domainHostFromURL(site.URL)
}

func (s *Server) handleTOTPCode(w http.ResponseWriter, r *http.Request, id string, accountIndex int) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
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

func (s *Server) handleImportBitwarden(w http.ResponseWriter, r *http.Request) {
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

	// Valida tudo antes de gravar. Itens inválidos não entram (e são
	// reportados); os válidos são gravados numa única transação.
	valid := make([]*vault.Item, 0, len(items))
	failures := make([]string, 0)
	for i := range items {
		item := &items[i]
		if err := validateItemForSave(item); err != nil {
			if len(failures) < 20 {
				failures = append(failures, fmt.Sprintf("%s: %v", item.Title, err))
			}
			continue
		}
		valid = append(valid, item)
	}
	mergedItems, err := s.mergeImportedSites(valid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(mergedItems) > 0 {
		if err := s.vault.SaveMany(mergedItems); err != nil {
			writeErr(w, http.StatusInternalServerError, "importação cancelada (nenhum item gravado): "+err.Error())
			return
		}
	}
	saved := len(mergedItems)
	s.touchActivity()
	s.audit("dashboard", "vault.import", r.Header.Get("Origin"), "", 0,
		fmt.Sprintf("saved=%d failed=%d", saved, len(items)-len(valid)))
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"saved":        saved,
		"failed":       len(items) - len(valid),
		"failures":     failures,
		"sites":        parsed.Sites,
		"accounts":     parsed.Accounts,
		"notes":        parsed.Notes,
		"skipped":      parsed.Skipped,
		"duplicates":   parsed.Duplicates,
		"skippedTypes": parsed.SkippedTypes,
	})
}

// mergeImportedSites dobra logins importados no site já existente com o mesmo
// domínio. Itens sem domínio permanecem separados (não são mesclados por
// título).
func (s *Server) mergeImportedSites(items []*vault.Item) ([]*vault.Item, error) {
	existing := make(map[string]*vault.Item)
	list, err := s.vault.List("")
	if err != nil {
		return nil, err
	}
	for _, sum := range list {
		if sum.Type != vault.TypeSite {
			continue
		}
		full, err := s.vault.Get(sum.ID)
		if err != nil || full.Site == nil || full.Site.Domain == "" {
			continue
		}
		existing[full.Site.Domain] = full
	}
	out := make([]*vault.Item, 0, len(items))
	seen := make(map[string]*vault.Item)
	for _, item := range items {
		if item.Type != vault.TypeSite || item.Site == nil || item.Site.Domain == "" {
			out = append(out, item)
			continue
		}
		target, ok := existing[item.Site.Domain]
		if !ok {
			if prev, ok := seen[item.Site.Domain]; ok {
				target = prev
			} else {
				seen[item.Site.Domain] = item
				out = append(out, item)
				continue
			}
		}
		target.Site.Accounts = append(target.Site.Accounts, item.Site.Accounts...)
		target.Site.Accounts, _ = vault.DedupAccounts(target.Site.Accounts)
		if target.Site.URL == "" {
			target.Site.URL = item.Site.URL
		}
		if _, already := seen[item.Site.Domain]; !already {
			seen[item.Site.Domain] = target
			out = append(out, target)
		}
	}
	return out, nil
}

func (s *Server) handleMergeByDomain(w http.ResponseWriter, r *http.Request) {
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
	res, err := s.vault.MergeByDomain()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.touchActivity()
	s.audit("dashboard", "vault.merge", r.Header.Get("Origin"), "", 0, "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDedup(w http.ResponseWriter, r *http.Request) {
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
	res, err := s.vault.DedupSites()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.touchActivity()
	s.audit("dashboard", "vault.dedup", r.Header.Get("Origin"), "", 0, "")
	writeJSON(w, http.StatusOK, res)
}
