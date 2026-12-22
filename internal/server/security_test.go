package server

import (
	"net/http"
	"testing"
	"time"
)

func TestSecurityCORSAndHost(t *testing.T) {
	env := newTestEnv(t)

	// 1. Host malicioso (DNS Rebinding) deve ser bloqueado.
	reqRebind := httptestRequest(t, http.MethodGet, "http://evil-rebinding.com/api/status", nil)
	wRebind := serve(env.handler, reqRebind)
	if wRebind.Code != http.StatusBadRequest {
		t.Fatalf("esperava 400 para Host malicioso, obteve %d", wRebind.Code)
	}

	// 2. Origem externa maliciosa deve ser rejeitada com 403.
	wEvil := env.do(http.MethodGet, "/api/status", nil, map[string]string{"Origin": "https://evil.com"})
	if wEvil.Code != http.StatusForbidden {
		t.Fatalf("esperava 403 para Origin externa, obteve %d", wEvil.Code)
	}
	if wEvil.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("não deveria retornar Access-Control-Allow-Origin para evil.com")
	}

	// 3. Outra porta local também não é o dashboard.
	wLocal := env.do(http.MethodGet, "/api/status", nil, map[string]string{"Origin": "http://127.0.0.1:9999"})
	if wLocal.Code != http.StatusForbidden {
		t.Fatalf("esperava 403 para outra porta local, obteve %d", wLocal.Code)
	}

	// 4. Origem exata do dashboard é aceita.
	wDash := env.do(http.MethodGet, "/api/status", nil, map[string]string{"Origin": "http://127.0.0.1:17890"})
	if wDash.Code != http.StatusOK {
		t.Fatalf("esperava 200 para o dashboard, obteve %d", wDash.Code)
	}

	// 5. Extensão não usa mais HTTP: origem de extensão é recusada no dashboard
	// e as rotas antigas respondem 410 quando chamadas sem Origin.
	wExt := env.do(http.MethodGet, "/api/status", nil, map[string]string{"Origin": testOriginA})
	if wExt.Code != http.StatusForbidden {
		t.Fatalf("esperava 403 para Origin de extensão no HTTP, obteve %d", wExt.Code)
	}
	wExt = env.do(http.MethodGet, "/api/extension/status", nil, nil)
	if wExt.Code != http.StatusGone {
		t.Fatalf("esperava 410 para /api/extension/status, obteve %d", wExt.Code)
	}
}

func TestSecurityUnlockRateLimiting(t *testing.T) {
	env := newTestEnv(t)
	env.vault.Lock()
	env.token = ""

	for i := 1; i <= 5; i++ {
		w := env.do(http.MethodPost, "/api/vault/unlock", map[string]string{"password": "senha-errada"}, map[string]string{
			"Origin":             "http://127.0.0.1:17890",
			"X-LocalPass-Client": "dashboard",
		})
		if i < 5 && w.Code != http.StatusUnauthorized {
			t.Fatalf("tentativa %d esperava 401, obteve %d: %s", i, w.Code, w.Body.String())
		}
	}

	w := env.do(http.MethodPost, "/api/vault/unlock", map[string]string{"password": testMaster}, map[string]string{
		"Origin":             "http://127.0.0.1:17890",
		"X-LocalPass-Client": "dashboard",
	})
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("esperava 429 após 5 falhas, obteve %d: %s", w.Code, w.Body.String())
	}
}

func TestSecurityAutoLock(t *testing.T) {
	env := newTestEnv(t)
	if !env.vault.IsUnlocked() {
		t.Fatal("esperava cofre desbloqueado após Create")
	}
	env.srv.SetInactivityTimeout(50 * time.Millisecond)
	time.Sleep(250 * time.Millisecond)
	if env.vault.IsUnlocked() {
		t.Fatal("esperava cofre bloqueado após timeout de inatividade")
	}
}
