package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/joaosantiago/localpass/internal/nativehost"
	"github.com/joaosantiago/localpass/internal/vault"
)

// 1/2. Identidade do dispositivo, nonce de uso único e revogação.
func TestP1NativeIdentityNonceAndRevoke(t *testing.T) {
	env := newTestEnv(t)
	c := env.startNative(t)

	// Origem diferente da permitida é recusada antes de qualquer nonce.
	bad := c.callErr("hello", map[string]interface{}{
		"origin": testOriginB, "deviceId": "", "version": 1,
	})
	if bad.Code != "forbidden_origin" {
		t.Fatalf("origem errada: esperava forbidden_origin, obteve %q (%s)", bad.Code, bad.Error)
	}

	id, secret := env.pairDevice(t, c)
	hello := c.hello(id)
	nonce, _ := hello["nonce"].(string)
	if nonce == "" {
		t.Fatal("hello sem nonce")
	}

	// MAC inválido não autentica.
	if env := c.callErr("auth", map[string]interface{}{
		"deviceId": id, "nonce": nonce, "mac": "00",
	}); env.Code != "unauthorized" {
		t.Fatalf("MAC inválido: esperava unauthorized, obteve %q", env.Code)
	}

	// O mesmo nonce não pode ser reutilizado (segunda tentativa, mesmo com MAC
	// correto, falha porque o desafio já foi consumido).
	mac, err := nativehost.ChallengeMAC(secret, nonce)
	if err != nil {
		t.Fatal(err)
	}
	replay := c.callErr("auth", map[string]interface{}{
		"deviceId": id, "nonce": nonce, "mac": mac,
	})
	if replay.Code != "nonce_invalid" {
		t.Fatalf("replay de nonce: esperava nonce_invalid, obteve %q", replay.Code)
	}

	// Nova sessão autentica normalmente.
	c2 := env.startNative(t)
	c2.authenticate(id, secret)

	// Revogar um dispositivo mata a sessão já aberta dele.
	w := env.do(http.MethodDelete, "/api/devices/"+id, nil, env.dashboardHeaders(""))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}
	denied := c2.callErr("match", map[string]interface{}{"origin": "https://example.com"})
	if denied.Code != "device_revoked" {
		t.Fatalf("após revoke: esperava device_revoked, obteve %q", denied.Code)
	}
}

func TestP1ExtensionIDFromEnv(t *testing.T) {
	const envOrigin = "chrome-extension://cccccccccccccccccccccccccccccccc"
	t.Setenv("LOCALPASS_EXTENSION_ID", "cccccccccccccccccccccccccccccccc")
	env := newTestEnv(t)

	// Outra origem não passa do hello.
	other := env.startNative(t)
	other.origin = testOriginA
	if resp := other.callErr("hello", map[string]interface{}{"origin": testOriginA}); resp.Code != "forbidden_origin" {
		t.Fatalf("ID fora da env: esperava forbidden_origin, obteve %q", resp.Code)
	}

	// A extensão da env pareia.
	c := env.startNative(t)
	if c.origin != envOrigin {
		t.Fatalf("origem esperada %s, helper montou %s", envOrigin, c.origin)
	}
	id, secret := env.pairDevice(t, c)
	c.authenticate(id, secret)
}

// 3/9/10. Grant de uso único, TTL, vínculo tab/frame, HTTPS-only.
func TestP0FillGrantReplayExpiryAndBinding(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com/login", "user", "pw-secreto", "", "")
	c, _ := env.authedNative(t)

	match := c.callOK("match", map[string]interface{}{"origin": "https://example.com"})
	creds := credsFrom(t, match)
	if len(creds) != 1 {
		t.Fatalf("esperava 1 credencial, obteve %d", len(creds))
	}

	// HTTP é negado no fill.
	if resp := c.callErr("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "http://example.com", "tabId": 1, "frameId": 0,
	}); resp.Code != "http_blocked" {
		t.Fatalf("HTTP fill: esperava http_blocked, obteve %q", resp.Code)
	}

	fill := func() string {
		res := c.callOK("fill.request", map[string]interface{}{
			"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
		})
		id, _ := res["grantId"].(string)
		if id == "" {
			t.Fatalf("fill sem grantId: %+v", res)
		}
		return id
	}

	grantID := fill()

	// Grant de outro tab/frame -> erro e não consome.
	if resp := c.callErr("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 8, "frameId": 0,
	}); resp.Code != "forbidden" {
		t.Fatalf("tab trocado: esperava forbidden, obteve %q", resp.Code)
	}

	// Uso válido -> segredo.
	c.callOK("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
	})

	// Replay -> grant_replay.
	if resp := c.callErr("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
	}); resp.Code != "grant_replay" {
		t.Fatalf("replay: esperava grant_replay, obteve %q", resp.Code)
	}

	// Expiração -> grant_invalid.
	env.srv.fillGrantTTL = time.Millisecond
	grantID = fill()
	time.Sleep(5 * time.Millisecond)
	if resp := c.callErr("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
	}); resp.Code != "grant_invalid" {
		t.Fatalf("grant expirado: esperava grant_invalid, obteve %q", resp.Code)
	}
}

// 4. Cofre bloqueado não entrega segredo.
func TestP0LockedVaultNoSecret(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	c, _ := env.authedNative(t)
	env.vault.Lock()

	if resp := c.callErr("match", map[string]interface{}{"origin": "https://example.com"}); resp.Code != "locked" {
		t.Fatalf("match bloqueado: esperava locked, obteve %q", resp.Code)
	}
	if resp := c.callErr("fill.request", map[string]interface{}{
		"itemId": "x", "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}); resp.Code != "locked" {
		t.Fatalf("fill bloqueado: esperava locked, obteve %q", resp.Code)
	}
}

// 5. Auditoria/log não contém senha nem TOTP.
func TestP0NoSecretInAudit(t *testing.T) {
	env := newTestEnv(t)
	const password = "SENHA-QUE-NAO-PODE-VAZAR"
	const totpSecret = "JBSWY3DPEHPK3PXP"
	env.createSite("example.com", "https://example.com", "user", password, totpSecret, "nota-secreta")
	c, _ := env.authedNative(t)

	match := c.callOK("match", map[string]interface{}{"origin": "https://example.com"})
	creds := credsFrom(t, match)
	fill := c.callOK("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	})
	grantID, _ := fill["grantId"].(string)
	c.callOK("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	})

	raw, err := json.Marshal(env.srv.AuditLog())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{password, totpSecret, "nota-secreta"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("auditoria vazou segredo %q: %s", secret, raw)
		}
	}
}

// 6. CSRF/create/unlock exigem origem exata e header de cliente.
func TestP0CSRFOnCreateAndUnlock(t *testing.T) {
	path := t.TempDir() + "/v.db"
	v, err := vault.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	srv := New(v)
	defer srv.Close()
	handler := srv.Handler()

	post := func(origin, client, password string) int {
		body, _ := json.Marshal(map[string]string{"password": password})
		req := httptestRequest(t, http.MethodPost, "http://127.0.0.1:17890/api/vault/create", body)
		req.Header.Set("Content-Type", "application/json")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if client != "" {
			req.Header.Set("X-LocalPass-Client", client)
		}
		return serve(handler, req).Code
	}

	if code := post("https://evil.com", "dashboard", testMaster); code != http.StatusForbidden {
		t.Fatalf("create com evil: esperava 403, obteve %d", code)
	}
	if v.Initialized() {
		t.Fatal("create cross-site não pode inicializar o cofre")
	}
	if code := post("http://127.0.0.1:17890", "", testMaster); code != http.StatusForbidden {
		t.Fatalf("create sem header de cliente: esperava 403, obteve %d", code)
	}
	if code := post("", "dashboard", testMaster); code != http.StatusForbidden {
		t.Fatalf("create sem Origin: esperava 403, obteve %d", code)
	}
	if code := post("http://127.0.0.1:17890", "dashboard", testMaster); code != http.StatusOK {
		t.Fatalf("create legítimo: esperava 200, obteve %d", code)
	}

	// Unlock cross-site não muda estado.
	srv.vault.Lock()
	body, _ := json.Marshal(map[string]string{"password": testMaster})
	req := httptestRequest(t, http.MethodPost, "http://127.0.0.1:17890/api/vault/unlock", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.com")
	req.Header.Set("X-LocalPass-Client", "dashboard")
	if code := serve(handler, req).Code; code != http.StatusForbidden {
		t.Fatalf("unlock evil: esperava 403, obteve %d", code)
	}
	if srv.vault.IsUnlocked() {
		t.Fatal("unlock cross-site não pode desbloquear")
	}
}

// 8/9 (estático) + 12. Cabeçalhos, CSP, status sem path e ausência de handlers inline.
func TestP0SecurityHeadersAndStaticXSS(t *testing.T) {
	env := newTestEnv(t)

	w := env.do(http.MethodGet, "/", nil, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("index: %d", w.Code)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP inesperada: %q", csp)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("X-Frame-Options ausente")
	}

	w = env.do(http.MethodGet, "/api/status", nil, nil)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control no-store ausente")
	}
	if bytes.Contains(w.Body.Bytes(), []byte(`"path"`)) {
		t.Fatalf("/api/status público não pode devolver path: %s", w.Body.String())
	}
	w = env.do(http.MethodGet, "/api/status", nil, map[string]string{"Authorization": "Bearer " + env.token})
	if !bytes.Contains(w.Body.Bytes(), []byte(`"path"`)) {
		t.Fatalf("/api/status autenticado deve poder devolver path: %s", w.Body.String())
	}
}

// 13/14/15/17. PUT/DELETE com step-up, domínio, round-trip e concorrência.
func TestP0ItemWriteStepUpDomainRoundTripConflict(t *testing.T) {
	env := newTestEnv(t)
	item := env.createSite("a.com", "https://a.com/login", "user", "pw", "JBSWY3DPEHPK3PXP", "nota do site")
	id := item["id"].(string)

	// GET completo para round-trip.
	w := env.do(http.MethodGet, "/api/items/"+id, nil, env.dashboardHeaders(""))
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	var original map[string]interface{}
	decodeJSON(t, w, &original)

	// Sem o token do dashboard, /api/items não abre nada (a extensão não tem
	// mais nenhum token HTTP).
	w = env.do(http.MethodGet, "/api/items", nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("GET /api/items sem token: esperava 401, obteve %d", w.Code)
	}
	w = env.do(http.MethodPut, "/api/items/"+id, original, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("PUT sem token: esperava 401, obteve %d", w.Code)
	}
	w = env.do(http.MethodDelete, "/api/items/"+id, nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("DELETE sem token: esperava 401, obteve %d", w.Code)
	}

	// Dashboard sem step-up também é negado.
	w = env.do(http.MethodPut, "/api/items/"+id, original, env.dashboardHeaders(""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("PUT sem step-up: esperava 403, obteve %d", w.Code)
	}

	stepUp := env.stepUp()
	w = env.do(http.MethodPut, "/api/items/"+id, original, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT round-trip: %d %s", w.Code, w.Body.String())
	}
	var saved map[string]interface{}
	decodeJSON(t, w, &saved)

	// Round-trip preserva notes/type/TOTP e avança updatedAt.
	if saved["type"] != "site" {
		t.Fatalf("tipo mudou: %v", saved["type"])
	}
	site := saved["site"].(map[string]interface{})
	if site["notes"] != "nota do site" {
		t.Fatalf("notes do site perdidas: %v", site["notes"])
	}
	acc := site["accounts"].([]interface{})[0].(map[string]interface{})
	if acc["notes"] != "nota da conta" || acc["totp"] != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("conta perdeu notes/TOTP: %+v", acc)
	}
	oldT, _ := time.Parse(time.RFC3339, original["updatedAt"].(string))
	newT, _ := time.Parse(time.RFC3339, saved["updatedAt"].(string))
	if !newT.After(oldT) {
		t.Fatalf("updatedAt não avançou: %v -> %v", oldT, newT)
	}

	// Concorrência: segundo PUT com updatedAt antigo -> 409.
	w = env.do(http.MethodPut, "/api/items/"+id, original, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusConflict {
		t.Fatalf("PUT concorrente: esperava 409, obteve %d: %s", w.Code, w.Body.String())
	}

	fresh := env.getMap("/api/items/" + id)

	// Domínio incoerente com URL -> 400.
	badURL := cloneMap(fresh)
	badURL["site"].(map[string]interface{})["url"] = "https://outro.com/login"
	w = env.do(http.MethodPut, "/api/items/"+id, badURL, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("domínio incoerente: esperava 400, obteve %d", w.Code)
	}

	// Troca de tipo -> 400.
	typeChange := cloneMap(fresh)
	typeChange["type"] = "password"
	w = env.do(http.MethodPut, "/api/items/"+id, typeChange, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("troca de tipo: esperava 400, obteve %d", w.Code)
	}

	// Repoint sem confirmação -> 400; com confirmação -> 200 e auditoria.
	repoint := cloneMap(env.getMap("/api/items/" + id))
	repoint["site"].(map[string]interface{})["domain"] = "b.com"
	repoint["site"].(map[string]interface{})["url"] = "https://b.com/login"
	w = env.do(http.MethodPut, "/api/items/"+id, repoint, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("repoint sem confirmação: esperava 400, obteve %d: %s", w.Code, w.Body.String())
	}
	repoint["confirmDomain"] = "a.com->b.com"
	w = env.do(http.MethodPut, "/api/items/"+id, repoint, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusOK {
		t.Fatalf("repoint com confirmação: %d %s", w.Code, w.Body.String())
	}

	foundDomainAudit := false
	for _, e := range env.srv.AuditLog() {
		if e.Action == "item.domain_change" {
			foundDomainAudit = true
		}
	}
	if !foundDomainAudit {
		t.Fatal("mudança de domínio não foi auditada")
	}

	// DELETE com step-up funciona e audita.
	w = env.do(http.MethodDelete, "/api/items/"+id, nil, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE com step-up: %d %s", w.Code, w.Body.String())
	}
	foundDeleteAudit := false
	for _, e := range env.srv.AuditLog() {
		if e.Action == "item.delete" {
			foundDeleteAudit = true
		}
	}
	if !foundDeleteAudit {
		t.Fatal("exclusão não auditada")
	}
}

func (e *testEnv) getMap(path string) map[string]interface{} {
	e.t.Helper()
	w := e.do(http.MethodGet, path, nil, e.dashboardHeaders(""))
	if w.Code != http.StatusOK {
		e.t.Fatalf("get %s: %d %s", path, w.Code, w.Body.String())
	}
	var out map[string]interface{}
	decodeJSON(e.t, w, &out)
	return out
}

func cloneMap(in map[string]interface{}) map[string]interface{} {
	raw, _ := json.Marshal(in)
	var out map[string]interface{}
	_ = json.Unmarshal(raw, &out)
	return out
}

// 16. TOTP inválido gera erro claro e não é salvo.
func TestP0InvalidTOTPRejected(t *testing.T) {
	env := newTestEnv(t)
	cases := []struct {
		name string
		body map[string]interface{}
		want string
	}{
		{
			name: "8 dígitos",
			body: map[string]interface{}{"type": "totp", "title": "x", "totp": map[string]string{"secret": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8"}},
			want: "dígitos",
		},
		{
			name: "60 segundos",
			body: map[string]interface{}{"type": "totp", "title": "x", "totp": map[string]string{"secret": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60"}},
			want: "período",
		},
		{
			name: "sem secret",
			body: map[string]interface{}{"type": "totp", "title": "x", "totp": map[string]string{"secret": "otpauth://totp/x?issuer=y"}},
			want: "secret",
		},
		{
			name: "Base32 inválido",
			body: map[string]interface{}{"type": "totp", "title": "x", "totp": map[string]string{"secret": "não-é-base32!"}},
			want: "Base32",
		},
	}
	stepUp := env.stepUp()
	for _, tc := range cases {
		w := env.do(http.MethodPost, "/api/items", tc.body, env.dashboardHeaders(stepUp))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s: esperava 400, obteve %d: %s", tc.name, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), tc.want) {
			t.Fatalf("%s: erro sem detalhe %q: %s", tc.name, tc.want, w.Body.String())
		}
	}

	// otpauth válido é normalizado para o secret Base32.
	w := env.do(http.MethodPost, "/api/items", map[string]interface{}{
		"type": "totp", "title": "ok", "totp": map[string]string{"secret": "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&algorithm=SHA1"},
	}, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusOK {
		t.Fatalf("otpauth válido: %d %s", w.Code, w.Body.String())
	}
	var item map[string]interface{}
	decodeJSON(t, w, &item)
	if item["totp"].(map[string]interface{})["secret"] != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("secret não normalizado: %+v", item["totp"])
	}
}

// Porta explícita no item não é reaproveitada em outra porta.
func TestP0OriginPortBinding(t *testing.T) {
	env := newTestEnv(t)
	item := env.createSite("example.com", "https://example.com:8443/login", "user", "pw", "", "")
	id := item["id"].(string)
	c, _ := env.authedNative(t)

	creds := credsFrom(t, c.callOK("match", map[string]interface{}{"origin": "https://example.com"}))
	if len(creds) != 0 {
		t.Fatalf("item de :8443 não pode casar na porta padrão: %+v", creds)
	}

	if resp := c.callErr("fill.request", map[string]interface{}{
		"itemId": id, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}); resp.Code != "forbidden" {
		t.Fatalf("fill em porta padrão: esperava forbidden, obteve %q", resp.Code)
	}
	c.callOK("fill.request", map[string]interface{}{
		"itemId": id, "origin": "https://example.com:8443", "tabId": 1, "frameId": 0,
	})
}

// Auto-lock: match/status não renovam atividade; fill renova.
func TestP0MatchDoesNotRenewActivity(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	c, _ := env.authedNative(t)

	old := time.Now().Add(-time.Minute)
	env.srv.activityMu.Lock()
	env.srv.lastActivity = old
	env.srv.activityMu.Unlock()

	c.callOK("match", map[string]interface{}{"origin": "https://example.com"})
	c.callOK("status", map[string]interface{}{})
	env.do(http.MethodGet, "/api/status", nil, nil)

	env.srv.activityMu.Lock()
	last := env.srv.lastActivity
	env.srv.activityMu.Unlock()
	if !last.Equal(old) {
		t.Fatalf("match/status renovaram atividade: %v -> %v", old, last)
	}
}
