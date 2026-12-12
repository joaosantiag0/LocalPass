package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// O caminho nativo devolve somente metadados no match; o segredo só sai no
// redeem de uso único, depois do nonce/pareamento.
func TestNativeExtensionMetadataAndFill(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("github.com", "https://github.com/login", "user@example.com", "senha-secreta", "", "")
	c, _ := env.authedNative(t)

	match := c.callOK("match", map[string]interface{}{"origin": "https://github.com"})
	raw, _ := json.Marshal(match)
	if bytes.Contains(raw, []byte(`"password"`)) || bytes.Contains(raw, []byte("senha-secreta")) {
		t.Fatalf("match não pode conter senha: %s", raw)
	}
	creds := credsFrom(t, match)
	if len(creds) != 1 || creds[0].Username != "user@example.com" || creds[0].ItemID == "" {
		t.Fatalf("metadados inesperados: %+v", creds)
	}

	fill := c.callOK("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "accountIndex": 0,
		"origin": "https://github.com", "tabId": 7, "frameId": 0,
	})
	raw, _ = json.Marshal(fill)
	if bytes.Contains(raw, []byte(`"password"`)) {
		t.Fatalf("fill.request não pode devolver segredo: %s", raw)
	}
	grantID, _ := fill["grantId"].(string)

	secret := c.callOK("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://github.com", "tabId": 7, "frameId": 0,
	})
	if secret["username"] != "user@example.com" || secret["password"] != "senha-secreta" {
		t.Fatalf("segredo inesperado: %+v", secret)
	}
}

// Nenhuma rota HTTP da extensão continua aceitando chamadas.
func TestExtensionHTTPEndpointsGone(t *testing.T) {
	env := newTestEnv(t)
	for _, path := range []string{
		"/api/extension/status",
		"/api/extension/match?origin=https%3A%2F%2Fexample.com",
		"/api/extension/pair/code",
		"/api/extension/pair",
		"/api/extension/fill",
		"/api/extension/unlock",
	} {
		w := env.do(http.MethodPost, path, map[string]string{}, nil)
		if w.Code != http.StatusGone {
			t.Fatalf("%s deveria responder 410, obteve %d: %s", path, w.Code, w.Body.String())
		}
	}
}
