package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/joaosantiago/localpass/internal/nativehost"
	"github.com/joaosantiago/localpass/internal/vault"
)

const (
	nativeProtocolVersion = 2
	nativeNonceTTL        = 60 * time.Second
	nativeIdleTimeout     = 30 * time.Minute
)

// nativeSession é uma conexão do NMH. O hello fixa a origem; o auth troca o
// nonce de uso único por uma assinatura do dispositivo (Ed25519/ECDSA P-256).
type nativeSession struct {
	origin     string
	deviceID   string
	authed     bool
	nonce      string
	nonceUntil time.Time
	nonceUsed  bool
}

// ListenUnix abre o socket do protocolo nativo. O socket fica 0600 dentro de um
// diretório 0700; um socket antigo sem ninguém escutando é removido.
func (s *Server) ListenUnix(path string) (net.Listener, error) {
	if err := nativehost.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		if conn, dialErr := net.DialTimeout("unix", path, 250*time.Millisecond); dialErr == nil {
			conn.Close()
			return nil, fmt.Errorf("já existe um LocalPass escutando em %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// ServeNative aceita conexões do NMH até o listener ser fechado.
func (s *Server) ServeNative(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("localpass: accept do socket nativo: %v", err)
			continue
		}
		go s.handleNativeConn(conn)
	}
}

func (s *Server) handleNativeConn(conn net.Conn) {
	defer conn.Close()
	sess := &nativeSession{}
	for {
		_ = conn.SetReadDeadline(time.Now().Add(nativeIdleTimeout))
		payload, err := nativehost.ReadFrame(conn)
		if err != nil {
			return
		}
		env, err := nativehost.DecodeEnvelope(payload)
		if err != nil {
			resp := nativeErr("", "error", "bad_request", err.Error())
			if writeErr := nativehost.WriteJSON(conn, resp); writeErr != nil {
				return
			}
			continue
		}
		resp := s.handleNativeEnvelope(sess, env)
		if err := nativehost.WriteJSON(conn, resp); err != nil {
			return
		}
	}
}

func nativeOK(id, typ string, data interface{}) nativehost.Envelope {
	raw, _ := json.Marshal(data)
	return nativehost.Envelope{ID: id, Type: typ, OK: true, Data: raw}
}

func nativeErr(id, typ, code, msg string) nativehost.Envelope {
	return nativehost.Envelope{ID: id, Type: typ, OK: false, Code: code, Error: msg}
}

func decodeNativeData(env nativehost.Envelope, dest interface{}) error {
	if len(env.Data) == 0 {
		return nil
	}
	return json.Unmarshal(env.Data, dest)
}

func (s *Server) expectedExtensionOrigin() string {
	if s.envExtOrigin != "" {
		return s.envExtOrigin
	}
	return nativehost.ExtensionOrigin(nativehost.DefaultExtensionID)
}

func (s *Server) handleNativeEnvelope(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	switch env.Type {
	case "hello":
		return s.nativeHello(sess, env)
	case "auth":
		return s.nativeAuth(sess, env)
	case "pair":
		return s.nativePair(sess, env)
	case "status":
		return s.nativeStatus(sess, env)
	case "unlock":
		return s.nativeUnlock(sess, env)
	case "lock":
		return s.nativeLock(sess, env)
	case "match":
		return s.nativeMatch(sess, env)
	case "fill.request":
		return s.nativeFillRequest(sess, env)
	case "fill.redeem":
		return s.nativeFillRedeem(sess, env)
	default:
		return nativeErr(env.ID, env.Type, "unknown_type", "tipo de mensagem desconhecido")
	}
}

func (s *Server) nativeHello(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	var req struct {
		Origin   string `json:"origin"`
		DeviceID string `json:"deviceId"`
		Name     string `json:"name"`
		Version  int    `json:"version"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	expected := s.expectedExtensionOrigin()
	origin := nativehost.NormalizeOrigin(req.Origin)
	if expected == "" || origin == "" || origin != expected {
		// Chrome só inicia hosts do allowed_origins, mas o daemon não confia
		// nisso: qualquer outra origem é recusada antes do nonce.
		s.audit("extension", "native.origin_denied", req.Origin, "", 0, "")
		return nativeErr(env.ID, env.Type, "forbidden_origin", "origem da extensão não permitida")
	}
	nonce, err := nativehost.NewNonce()
	if err != nil {
		return nativeErr(env.ID, env.Type, "internal", "não foi possível gerar o desafio")
	}
	sess.origin = origin
	sess.deviceID = strings.TrimSpace(req.DeviceID)
	sess.authed = false
	sess.nonce = nonce
	sess.nonceUntil = time.Now().Add(nativeNonceTTL)
	sess.nonceUsed = false

	paired := false
	if sess.deviceID != "" {
		if d, err := s.vault.GetDevice(sess.deviceID); err == nil &&
			d.Origin == origin && d.PublicKey != "" && !d.IsExpired(time.Now()) {
			paired = true
		}
	}
	return nativeOK(env.ID, env.Type, map[string]interface{}{
		"nonce":       nonce,
		"paired":      paired,
		"unlocked":    s.vault.IsUnlocked(),
		"vaultExists": s.vault.Initialized(),
		"protocol":    nativeProtocolVersion,
	})
}

func (s *Server) nativeAuth(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if sess.nonce == "" || sess.nonceUsed || time.Now().After(sess.nonceUntil) {
		return nativeErr(env.ID, env.Type, "nonce_invalid", "desafio expirado ou já usado; reconecte")
	}
	var req struct {
		DeviceID  string `json:"deviceId"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	// Cada nonce vale uma única tentativa, mesmo falha: evita oráculo de
	// assinatura.
	sess.nonceUsed = true
	if subtle.ConstantTimeCompare([]byte(req.Nonce), []byte(sess.nonce)) != 1 {
		s.audit("extension", "native.auth_nonce_denied", sess.origin, "", 0, "")
		return nativeErr(env.ID, env.Type, "nonce_invalid", "desafio não corresponde a esta sessão")
	}
	deviceID := strings.TrimSpace(req.DeviceID)
	if deviceID == "" {
		deviceID = sess.deviceID
	}
	if deviceID == "" {
		return nativeErr(env.ID, env.Type, "not_paired", "dispositivo não pareado")
	}
	device, err := s.vault.GetDevice(deviceID)
	if err != nil {
		return nativeErr(env.ID, env.Type, "not_paired", "dispositivo não pareado")
	}
	if device.IsExpired(time.Now()) {
		s.audit("extension", "native.auth_expired", sess.origin, "", 0, "device="+deviceID)
		return nativeErr(env.ID, env.Type, "device_expired", "dispositivo expirado por falta de uso; pareie novamente")
	}
	if device.Origin != sess.origin || device.PublicKey == "" {
		s.audit("extension", "native.auth_denied", sess.origin, "", 0, "device="+deviceID)
		return nativeErr(env.ID, env.Type, "device_revoked", "dispositivo revogado ou de outra extensão")
	}
	if !nativehost.VerifySignature(device.Alg, device.PublicKey, sess.nonce, req.Signature) {
		s.audit("extension", "native.auth_bad_signature", sess.origin, "", 0, "device="+deviceID)
		return nativeErr(env.ID, env.Type, "unauthorized", "prova de pareamento inválida")
	}
	sess.deviceID = deviceID
	sess.authed = true
	sess.nonce = ""
	_ = s.vault.TouchDevice(deviceID, time.Now())
	s.audit("extension", "native.auth", sess.origin, "", 0, "device="+deviceID)
	return nativeOK(env.ID, env.Type, map[string]interface{}{
		"paired":      true,
		"unlocked":    s.vault.IsUnlocked(),
		"vaultExists": s.vault.Initialized(),
	})
}

// requireNativeAuth confirma que a sessão está autenticada e que o dispositivo
// continua ativo e dentro do prazo. A checagem no banco mata sessões de um
// dispositivo revogado/expirado mesmo que o socket já estivesse aberto.
func (s *Server) requireNativeAuth(sess *nativeSession, env nativehost.Envelope) *nativehost.Envelope {
	if !sess.authed || sess.deviceID == "" {
		resp := nativeErr(env.ID, env.Type, "unauthorized", "sessão não autenticada")
		return &resp
	}
	device, err := s.vault.GetDevice(sess.deviceID)
	if err != nil || device.Origin != sess.origin || device.PublicKey == "" {
		sess.authed = false
		resp := nativeErr(env.ID, env.Type, "device_revoked", "dispositivo revogado; pareie novamente")
		return &resp
	}
	if device.IsExpired(time.Now()) {
		sess.authed = false
		resp := nativeErr(env.ID, env.Type, "device_expired", "dispositivo expirado por falta de uso; pareie novamente")
		return &resp
	}
	return nil
}

func (s *Server) nativePair(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	expected := s.expectedExtensionOrigin()
	if sess.origin == "" || sess.origin != expected {
		return nativeErr(env.ID, env.Type, "forbidden_origin", "origem da extensão não permitida")
	}
	var req struct {
		Code             string `json:"code"`
		Name             string `json:"name"`
		Alg              string `json:"alg"`
		PublicKey        string `json:"publicKey"`
		PreviousDeviceID string `json:"previousDeviceId"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	// A chave é validada antes de consumir o código: um pareamento malformado
	// não queima o código de uso único.
	alg := nativehost.NormalizeDeviceAlgorithm(req.Alg)
	if alg == "" {
		return nativeErr(env.ID, env.Type, "bad_request", "algoritmo de chave do dispositivo não suportado")
	}
	if err := nativehost.ValidateDevicePublicKey(alg, req.PublicKey); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "chave pública do dispositivo inválida")
	}
	gen := s.currentAuthGen()
	if !s.consumePairCode(req.Code) {
		s.audit("extension", "native.pair_denied", sess.origin, "", 0, "")
		return nativeErr(env.ID, env.Type, "pair_code_invalid", "código de pareamento inválido ou expirado")
	}
	if s.currentAuthGen() != gen {
		return nativeErr(env.ID, env.Type, "stale", "lock/revogação durante o pareamento; gere um novo código")
	}
	deviceID, err := nativehost.NewDeviceID()
	if err != nil {
		return nativeErr(env.ID, env.Type, "internal", "não foi possível gerar o dispositivo")
	}
	device := &vault.Device{
		ID:        deviceID,
		Origin:    sess.origin,
		Name:      sanitizeDeviceName(req.Name),
		Alg:       alg,
		PublicKey: strings.TrimSpace(req.PublicKey),
		CreatedAt: time.Now(),
	}
	if err := s.vault.CreateDevice(device); err != nil {
		return nativeErr(env.ID, env.Type, "internal", "não foi possível salvar o pareamento")
	}
	s.runAfterPairCreate()
	// Se um lock/revogação aconteceu durante a gravação, o dispositivo não pode
	// ressuscitar: apaga e falha fechado.
	if s.currentAuthGen() != gen {
		_ = s.vault.DeleteDevice(deviceID)
		return nativeErr(env.ID, env.Type, "stale", "lock/revogação durante o pareamento; gere um novo código")
	}
	// Re-pareamento do mesmo navegador: remove o dispositivo anterior para não
	// deixar um segundo dispositivo órfão no dashboard.
	if prev := strings.TrimSpace(req.PreviousDeviceID); prev != "" && prev != deviceID {
		if old, err := s.vault.GetDevice(prev); err == nil && old.Origin == sess.origin {
			_ = s.vault.DeleteDevice(prev)
		}
	}
	sess.deviceID = deviceID
	sess.authed = false
	s.audit("extension", "native.pair", sess.origin, "", 0, "device="+deviceID+" alg="+alg)
	return nativeOK(env.ID, env.Type, map[string]interface{}{
		"deviceId":  deviceID,
		"origin":    sess.origin,
		"name":      device.Name,
		"alg":       alg,
		"protocol":  nativeProtocolVersion,
		"createdAt": device.CreatedAt.UTC().Format(time.RFC3339),
	})
}

func (s *Server) nativeStatus(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if !sess.authed {
		return nativeOK(env.ID, env.Type, map[string]interface{}{
			"paired":      false,
			"unlocked":    false,
			"vaultExists": s.vault.Initialized(),
		})
	}
	if resp := s.requireNativeAuth(sess, env); resp != nil {
		return *resp
	}
	return nativeOK(env.ID, env.Type, map[string]interface{}{
		"paired":      true,
		"unlocked":    s.vault.IsUnlocked(),
		"vaultExists": s.vault.Initialized(),
	})
}

func (s *Server) nativeUnlock(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if resp := s.requireNativeAuth(sess, env); resp != nil {
		return *resp
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	if remaining, ok := s.limiter.begin(time.Now(), maxStepUpTries); !ok {
		return nativeErr(env.ID, env.Type, "rate_limited",
			fmt.Sprintf("Muitas tentativas incorretas. Tente novamente em %d segundos.", remaining))
	}
	gen := s.currentAuthGen()
	if err := s.vault.Unlock(req.Password); err != nil {
		s.limiter.failSimple(time.Now(), maxStepUpTries)
		return nativeErr(env.ID, env.Type, "unauthorized", "senha mestra incorreta")
	}
	s.limiter.success()
	s.runAfterUnlock()
	// Lock/revogação durante a derivação: não deixa o cofre aberto por uma
	// operação que já perdeu a corrida.
	if s.currentAuthGen() != gen {
		s.vault.Lock()
		s.clearToken()
		return nativeErr(env.ID, env.Type, "stale", "o cofre foi bloqueado durante o desbloqueio; tente novamente")
	}
	s.touchActivity()
	s.audit("extension", "native.unlock", sess.origin, "", 0, "device="+sess.deviceID)
	return nativeOK(env.ID, env.Type, map[string]interface{}{"unlocked": true})
}

func (s *Server) nativeLock(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if resp := s.requireNativeAuth(sess, env); resp != nil {
		return *resp
	}
	s.vault.Lock()
	s.clearToken()
	s.clearEphemeralState()
	s.audit("extension", "native.lock", sess.origin, "", 0, "device="+sess.deviceID)
	return nativeOK(env.ID, env.Type, map[string]interface{}{"locked": true})
}

func (s *Server) nativeMatch(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if resp := s.requireNativeAuth(sess, env); resp != nil {
		return *resp
	}
	if !s.vault.IsUnlocked() {
		return nativeErr(env.ID, env.Type, "locked", "cofre bloqueado")
	}
	var req struct {
		Origin string `json:"origin"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	origin := normalizeWebOrigin(req.Origin)
	if origin == "" {
		return nativeErr(env.ID, env.Type, "bad_request", "origem inválida")
	}
	// HTTPS-only e metadata-only: match nunca devolve senha/TOTP.
	if !strings.HasPrefix(origin, "https://") {
		return nativeOK(env.ID, env.Type, map[string]interface{}{
			"creds":       []extensionCredential{},
			"httpBlocked": true,
		})
	}
	creds, err := s.matchCredentials(origin)
	if err != nil {
		return nativeErr(env.ID, env.Type, "internal", err.Error())
	}
	if creds == nil {
		creds = []extensionCredential{}
	}
	return nativeOK(env.ID, env.Type, map[string]interface{}{"creds": creds})
}

func (s *Server) nativeFillRequest(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if resp := s.requireNativeAuth(sess, env); resp != nil {
		return *resp
	}
	if !s.vault.IsUnlocked() {
		return nativeErr(env.ID, env.Type, "locked", "cofre bloqueado")
	}
	var req struct {
		ItemID       string `json:"itemId"`
		AccountIndex int    `json:"accountIndex"`
		Origin       string `json:"origin"`
		TabID        int    `json:"tabId"`
		FrameID      int    `json:"frameId"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	origin := normalizeWebOrigin(req.Origin)
	if origin == "" {
		return nativeErr(env.ID, env.Type, "bad_request", "origem inválida")
	}
	if req.TabID < 0 || req.FrameID < 0 {
		return nativeErr(env.ID, env.Type, "bad_request", "tabId/frameId inválidos")
	}
	if !strings.HasPrefix(origin, "https://") {
		return nativeErr(env.ID, env.Type, "http_blocked", "preenchimento bloqueado em páginas HTTP")
	}
	item, err := s.vault.Get(req.ItemID)
	if err != nil {
		return nativeErr(env.ID, env.Type, "not_found", "item não encontrado")
	}
	if !s.itemMatchesOrigin(item, origin) {
		return nativeErr(env.ID, env.Type, "forbidden", "item não pertence à origem da aba")
	}
	if err := checkAccountIndex(item, req.AccountIndex); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", err.Error())
	}

	grantID := randomToken()
	expires := time.Now().Add(s.fillGrantTTL)
	s.fillMu.Lock()
	s.cleanupGrantsLocked()
	if len(s.fillGrants) >= maxActiveGrants {
		s.fillMu.Unlock()
		return nativeErr(env.ID, env.Type, "rate_limited", "muitos grants ativos; aguarde alguns segundos")
	}
	s.fillGrants[grantID] = &fillGrant{
		DeviceID:     sess.deviceID,
		Origin:       origin,
		TabID:        req.TabID,
		FrameID:      req.FrameID,
		ItemID:       req.ItemID,
		AccountIndex: req.AccountIndex,
		Gen:          s.currentAuthGen(),
		ExpiresAt:    expires,
	}
	s.fillMu.Unlock()

	s.audit("extension", "fill.request", origin, req.ItemID, req.AccountIndex,
		fmt.Sprintf("tab=%d frame=%d", req.TabID, req.FrameID))
	return nativeOK(env.ID, env.Type, map[string]interface{}{
		"grantId":   grantID,
		"expiresAt": expires.UTC().Format(time.RFC3339),
	})
}

func (s *Server) nativeFillRedeem(sess *nativeSession, env nativehost.Envelope) nativehost.Envelope {
	if resp := s.requireNativeAuth(sess, env); resp != nil {
		return *resp
	}
	if !s.vault.IsUnlocked() {
		return nativeErr(env.ID, env.Type, "locked", "cofre bloqueado")
	}
	var req struct {
		GrantID string `json:"grantId"`
		Origin  string `json:"origin"`
		TabID   int    `json:"tabId"`
		FrameID int    `json:"frameId"`
	}
	if err := decodeNativeData(env, &req); err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", "JSON inválido")
	}
	origin := normalizeWebOrigin(req.Origin)
	now := time.Now()

	s.fillMu.Lock()
	// A geração é lida dentro do lock de grants: lock/revogação incrementam a
	// geração antes de limpar o mapa, na mesma seção crítica.
	gen := s.currentAuthGen()
	s.cleanupGrantsLocked()
	if usedAt, ok := s.usedGrants[req.GrantID]; ok && now.Before(usedAt) {
		s.fillMu.Unlock()
		s.audit("extension", "fill.replay", origin, "", 0, "")
		return nativeErr(env.ID, env.Type, "grant_replay", "grant já utilizado")
	}
	grant, ok := s.fillGrants[req.GrantID]
	if !ok || now.After(grant.ExpiresAt) {
		if ok {
			delete(s.fillGrants, req.GrantID)
		}
		s.fillMu.Unlock()
		return nativeErr(env.ID, env.Type, "grant_invalid", "grant inválido ou expirado")
	}
	if grant.Gen != gen {
		delete(s.fillGrants, req.GrantID)
		s.fillMu.Unlock()
		s.audit("extension", "fill.stale_generation", origin, grant.ItemID, grant.AccountIndex, "")
		return nativeErr(env.ID, env.Type, "stale", "o cofre foi bloqueado/revogado; tente novamente")
	}
	if grant.Origin != origin || grant.TabID != req.TabID || grant.FrameID != req.FrameID {
		s.fillMu.Unlock()
		s.audit("extension", "fill.binding_denied", origin, grant.ItemID, grant.AccountIndex, "")
		return nativeErr(env.ID, env.Type, "forbidden", "grant não pertence a esta origem/aba/frame")
	}
	// O grant é do dispositivo autenticado que o pediu. Outro navegador pareado
	// (mesmo usuário, outro DeviceID) não resgata o segredo.
	if grant.DeviceID == "" || grant.DeviceID != sess.deviceID {
		s.fillMu.Unlock()
		s.audit("extension", "fill.device_denied", origin, grant.ItemID, grant.AccountIndex, "")
		return nativeErr(env.ID, env.Type, "forbidden", "grant não pertence a este dispositivo")
	}
	// Uso único: consome antes de entregar o segredo.
	delete(s.fillGrants, req.GrantID)
	s.usedGrants[req.GrantID] = now.Add(s.fillGrantTTL * 2)
	s.fillMu.Unlock()

	item, err := s.vault.Get(grant.ItemID)
	if err != nil {
		return nativeErr(env.ID, env.Type, "not_found", "item não encontrado")
	}
	username, password, totpSecret, err := extractCredential(item, grant.AccountIndex)
	if err != nil {
		return nativeErr(env.ID, env.Type, "bad_request", err.Error())
	}
	// O lock pode ter acontecido durante a leitura do item. Se a geração mudou,
	// o segredo é descartado e o grant já consumido não é reutilizável.
	s.fillMu.Lock()
	stillCurrent := s.currentAuthGen() == gen
	s.fillMu.Unlock()
	if !stillCurrent {
		s.audit("extension", "fill.stale_generation", origin, grant.ItemID, grant.AccountIndex, "")
		return nativeErr(env.ID, env.Type, "stale", "o cofre foi bloqueado/revogado; tente novamente")
	}
	code, remaining := generateTOTPCode(totpSecret, now)
	s.touchActivity()
	s.audit("extension", "fill.redeem", origin, grant.ItemID, grant.AccountIndex,
		fmt.Sprintf("tab=%d frame=%d", grant.TabID, grant.FrameID))
	return nativeOK(env.ID, env.Type, map[string]interface{}{
		"itemId":        grant.ItemID,
		"accountIndex":  grant.AccountIndex,
		"username":      username,
		"password":      password,
		"totpCode":      code,
		"totpRemaining": remaining,
	})
}
