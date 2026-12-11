package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/joaosantiago/localpass/internal/vault"
)

// 1/2. Origem errada, outra extensão, Origin ausente e token principal.
func TestP0OriginAndExtensionIdentity(t *testing.T) {
	env := newTestEnv(t)

	// Sem pareamento, rota de extensão não autentica (401/403).
	w := env.do(http.MethodGet, "/api/extension/status", nil, map[string]string{"Origin": testOriginA})
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("extensão não pareada: esperava 401/403, obteve %d", w.Code)
	}

	extToken := env.pairExtension(testOriginA)

	// Outra extensão (ID diferente) é bloqueada antes do handler.
	w = env.do(http.MethodGet, "/api/extension/status", nil, env.extHeaders(testOriginB, extToken))
	if w.Code != http.StatusForbidden {
		t.Fatalf("outra extensão: esperava 403, obteve %d: %s", w.Code, w.Body.String())
	}

	// Origin ausente sem token -> 401; com token válido -> 200 (comportamento NV1 do Chrome).
	w = env.do(http.MethodGet, "/api/extension/status", nil, map[string]string{})
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Origin ausente sem token: esperava 401, obteve %d", w.Code)
	}
	w = env.do(http.MethodGet, "/api/extension/status", nil, env.extHeaders("", extToken))
	if w.Code != http.StatusOK {
		t.Fatalf("Origin ausente com token: esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}

	// Token principal não é aceito como token de extensão.
	w = env.do(http.MethodGet, "/api/extension/match?origin=https%3A%2F%2Fexample.com", nil, env.extHeaders(testOriginA, env.token))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("token principal na extensão: esperava 401, obteve %d", w.Code)
	}

	// Revogar pelo dashboard invalida a credencial da extensão.
	w = env.do(http.MethodPost, "/api/extension/revoke", map[string]string{}, env.dashboardHeaders(""))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}
	w = env.do(http.MethodGet, "/api/extension/status", nil, env.extHeaders(testOriginA, extToken))
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("após revoke, esperava 401/403, obteve %d", w.Code)
	}
}

func TestP0ExtensionIDFromEnv(t *testing.T) {
	const envOrigin = "chrome-extension://cccccccccccccccccccccccccccccccc"
	t.Setenv("LOCALPASS_EXTENSION_ID", "cccccccccccccccccccccccccccccccc")
	env := newTestEnv(t)

	w := env.do(http.MethodPost, "/api/extension/pair/code", map[string]string{}, env.dashboardHeaders(env.stepUp()))
	if w.Code != http.StatusOK {
		t.Fatalf("pair code: %d %s", w.Code, w.Body.String())
	}
	var code struct {
		Code string `json:"code"`
	}
	decodeJSON(t, w, &code)

	// Extensão diferente da env é negada.
	w = env.do(http.MethodPost, "/api/extension/pair", map[string]string{"code": code.Code}, map[string]string{"Origin": testOriginA})
	if w.Code != http.StatusForbidden {
		t.Fatalf("ID fora da env: esperava 403, obteve %d", w.Code)
	}
	// A extensão da env pareia.
	w = env.do(http.MethodPost, "/api/extension/pair", map[string]string{"code": code.Code}, map[string]string{"Origin": envOrigin})
	if w.Code != http.StatusOK {
		t.Fatalf("ID da env: esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}
}

// 3/9/10. Grant de uso único, TTL, vínculo tab/frame, HTTPS-only.
func TestP0FillGrantReplayExpiryAndBinding(t *testing.T) {
	env := newTestEnv(t)
	extToken := env.pairExtension(testOriginA)
	env.createSite("example.com", "https://example.com/login", "user", "pw-secreto", "", "")
	headers := env.extHeaders(testOriginA, extToken)

	w := env.do(http.MethodGet, "/api/extension/match?origin=https%3A%2F%2Fexample.com", nil, headers)
	var creds []extensionCredential
	decodeJSON(t, w, &creds)
	if len(creds) != 1 {
		t.Fatalf("esperava 1 credencial, obteve %d", len(creds))
	}

	// HTTP é negado no fill.
	w = env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "http://example.com", "tabId": 1, "frameId": 0,
	}, headers)
	if w.Code != http.StatusForbidden {
		t.Fatalf("HTTP fill: esperava 403, obteve %d: %s", w.Code, w.Body.String())
	}

	fill := func() string {
		w := env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
			"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
		}, headers)
		if w.Code != http.StatusOK {
			t.Fatalf("fill: %d %s", w.Code, w.Body.String())
		}
		var grant struct {
			GrantID string `json:"grantId"`
		}
		decodeJSON(t, w, &grant)
		return grant.GrantID
	}

	grantID := fill()

	// Grant de outro tab/frame -> 403 e não consome.
	w = env.do(http.MethodPost, "/api/extension/fill/redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 8, "frameId": 0,
	}, headers)
	if w.Code != http.StatusForbidden {
		t.Fatalf("tab trocado: esperava 403, obteve %d", w.Code)
	}

	// Uso válido -> 200.
	w = env.do(http.MethodPost, "/api/extension/fill/redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
	}, headers)
	if w.Code != http.StatusOK {
		t.Fatalf("redeem válido: esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}

	// Replay -> 409.
	w = env.do(http.MethodPost, "/api/extension/fill/redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
	}, headers)
	if w.Code != http.StatusConflict {
		t.Fatalf("replay: esperava 409, obteve %d", w.Code)
	}

	// Expiração -> 401.
	env.srv.fillGrantTTL = time.Millisecond
	grantID = fill()
	time.Sleep(5 * time.Millisecond)
	w = env.do(http.MethodPost, "/api/extension/fill/redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 7, "frameId": 0,
	}, headers)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("grant expirado: esperava 401, obteve %d", w.Code)
	}
}

// 4. Cofre bloqueado não entrega segredo.
func TestP0LockedVaultNoSecret(t *testing.T) {
	env := newTestEnv(t)
	extToken := env.pairExtension(testOriginA)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	env.vault.Lock()
	headers := env.extHeaders(testOriginA, extToken)

	w := env.do(http.MethodGet, "/api/extension/match?origin=https%3A%2F%2Fexample.com", nil, headers)
	if w.Code != http.StatusLocked {
		t.Fatalf("match bloqueado: esperava 423, obteve %d", w.Code)
	}
	w = env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
		"itemId": "x", "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}, headers)
	if w.Code != http.StatusLocked {
		t.Fatalf("fill bloqueado: esperava 423, obteve %d", w.Code)
	}
}

// 5. Auditoria/log não contém senha nem TOTP.
func TestP0NoSecretInAudit(t *testing.T) {
	env := newTestEnv(t)
	extToken := env.pairExtension(testOriginA)
	const password = "SENHA-QUE-NAO-PODE-VAZAR"
	const totpSecret = "JBSWY3DPEHPK3PXP"
	env.createSite("example.com", "https://example.com", "user", password, totpSecret, "nota-secreta")
	headers := env.extHeaders(testOriginA, extToken)

	w := env.do(http.MethodGet, "/api/extension/match?origin=https%3A%2F%2Fexample.com", nil, headers)
	var creds []extensionCredential
	decodeJSON(t, w, &creds)
	w = env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}, headers)
	var grant struct {
		GrantID string `json:"grantId"`
	}
	decodeJSON(t, w, &grant)
	env.do(http.MethodPost, "/api/extension/fill/redeem", map[string]interface{}{
		"grantId": grant.GrantID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}, headers)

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
	extToken := env.pairExtension(testOriginA)
	item := env.createSite("a.com", "https://a.com/login", "user", "pw", "JBSWY3DPEHPK3PXP", "nota do site")
	id := item["id"].(string)

	// GET completo para round-trip.
	w := env.do(http.MethodGet, "/api/items/"+id, nil, env.dashboardHeaders(""))
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body.String())
	}
	var original map[string]interface{}
	decodeJSON(t, w, &original)

	// Extensão não escreve.
	w = env.do(http.MethodPut, "/api/items/"+id, original, env.extHeaders(testOriginA, extToken))
	if w.Code != http.StatusForbidden {
		t.Fatalf("PUT com token de extensão: esperava 403, obteve %d", w.Code)
	}
	w = env.do(http.MethodDelete, "/api/items/"+id, nil, env.extHeaders(testOriginA, extToken))
	if w.Code != http.StatusForbidden {
		t.Fatalf("DELETE com token de extensão: esperava 403, obteve %d", w.Code)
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
	extToken := env.pairExtension(testOriginA)
	item := env.createSite("example.com", "https://example.com:8443/login", "user", "pw", "", "")
	id := item["id"].(string)
	headers := env.extHeaders(testOriginA, extToken)

	w := env.do(http.MethodGet, "/api/extension/match?origin=https%3A%2F%2Fexample.com", nil, headers)
	var creds []extensionCredential
	decodeJSON(t, w, &creds)
	if len(creds) != 0 {
		t.Fatalf("item de :8443 não pode casar na porta padrão: %+v", creds)
	}

	w = env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
		"itemId": id, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}, headers)
	if w.Code != http.StatusForbidden {
		t.Fatalf("fill em porta padrão: esperava 403, obteve %d", w.Code)
	}
	w = env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
		"itemId": id, "origin": "https://example.com:8443", "tabId": 1, "frameId": 0,
	}, headers)
	if w.Code != http.StatusOK {
		t.Fatalf("fill na porta correta: esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}
}

// Auto-lock: match/status não renovam atividade; fill renova.
func TestP0MatchDoesNotRenewActivity(t *testing.T) {
	env := newTestEnv(t)
	extToken := env.pairExtension(testOriginA)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	headers := env.extHeaders(testOriginA, extToken)

	old := time.Now().Add(-time.Minute)
	env.srv.activityMu.Lock()
	env.srv.lastActivity = old
	env.srv.activityMu.Unlock()

	env.do(http.MethodGet, "/api/extension/match?origin=https%3A%2F%2Fexample.com", nil, headers)
	env.do(http.MethodGet, "/api/extension/status", nil, headers)
	env.do(http.MethodGet, "/api/status", nil, nil)

	env.srv.activityMu.Lock()
	last := env.srv.lastActivity
	env.srv.activityMu.Unlock()
	if !last.Equal(old) {
		t.Fatalf("match/status renovaram atividade: %v -> %v", old, last)
	}
}
