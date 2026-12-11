package server

import (
	"bytes"
	"net/http"
	"testing"
)

// match devolve somente metadados; o segredo só sai no fill/redeem de uso único.
func TestExtensionMetadataAndFill(t *testing.T) {
	env := newTestEnv(t)
	extToken := env.pairExtension(testOriginA)
	env.createSite("github.com", "https://github.com/login", "user@example.com", "senha-secreta", "", "")

	w := env.do(http.MethodGet,
		"/api/extension/match?origin=https%3A%2F%2Fgithub.com",
		nil, env.extHeaders(testOriginA, extToken))
	if w.Code != http.StatusOK {
		t.Fatalf("match esperava 200, obteve %d: %s", w.Code, w.Body.String())
	}
	var creds []extensionCredential
	decodeJSON(t, w, &creds)
	if len(creds) != 1 {
		t.Fatalf("esperava 1 credencial, obteve %d", len(creds))
	}
	if creds[0].Username != "user@example.com" || creds[0].ItemID == "" {
		t.Fatalf("metadados inesperados: %+v", creds[0])
	}
	if bytes.Contains(w.Body.Bytes(), []byte(`"password"`)) {
		t.Fatalf("match não pode conter password: %s", w.Body.String())
	}

	fill := env.do(http.MethodPost, "/api/extension/fill", map[string]interface{}{
		"itemId": creds[0].ItemID, "accountIndex": 0,
		"origin": "https://github.com", "tabId": 7, "frameId": 0,
	}, env.extHeaders(testOriginA, extToken))
	if fill.Code != http.StatusOK {
		t.Fatalf("fill esperava 200, obteve %d: %s", fill.Code, fill.Body.String())
	}
	if bytes.Contains(fill.Body.Bytes(), []byte(`"password"`)) {
		t.Fatalf("fill não pode devolver o segredo antes do redeem: %s", fill.Body.String())
	}
	var grant struct {
		GrantID string `json:"grantId"`
	}
	decodeJSON(t, fill, &grant)

	redeem := env.do(http.MethodPost, "/api/extension/fill/redeem", map[string]interface{}{
		"grantId": grant.GrantID, "origin": "https://github.com", "tabId": 7, "frameId": 0,
	}, env.extHeaders(testOriginA, extToken))
	if redeem.Code != http.StatusOK {
		t.Fatalf("redeem esperava 200, obteve %d: %s", redeem.Code, redeem.Body.String())
	}
	var secret struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decodeJSON(t, redeem, &secret)
	if secret.Username != "user@example.com" || secret.Password != "senha-secreta" {
		t.Fatalf("segredo inesperado: %+v", secret)
	}
}
