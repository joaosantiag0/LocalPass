package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/joaosantiago/localpass/internal/vault"
)

func TestSecurityCORSAndHost(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	v, err := vault.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	defer os.Remove(path)

	srv := New(v)
	defer srv.Close()
	handler := srv.Handler()

	// 1. Host malicioso (DNS Rebinding) deve ser bloqueado
	reqRebind := httptest.NewRequest(http.MethodGet, "http://evil-rebinding.com/api/status", nil)
	wRebind := httptest.NewRecorder()
	handler.ServeHTTP(wRebind, reqRebind)
	if wRebind.Code != http.StatusBadRequest {
		t.Fatalf("esperava 400 para Host malicioso, obteve %d", wRebind.Code)
	}

	// 2. Origem externa maliciosa (ex: evil.com) deve ser rejeitada com 403
	reqEvilOrigin := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17890/api/status", nil)
	reqEvilOrigin.Header.Set("Origin", "https://evil.com")
	wEvilOrigin := httptest.NewRecorder()
	handler.ServeHTTP(wEvilOrigin, reqEvilOrigin)
	if wEvilOrigin.Code != http.StatusForbidden {
		t.Fatalf("esperava 403 para Origin externa, obteve %d", wEvilOrigin.Code)
	}
	if wEvilOrigin.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("não deveria retornar Access-Control-Allow-Origin para evil.com")
	}

	// 3. Origem de extensão Chrome deve ser permitida
	reqExt := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17890/api/status", nil)
	extOrigin := "chrome-extension://abcdefghijklmnopqrstuvwxyz123456"
	reqExt.Header.Set("Origin", extOrigin)
	wExt := httptest.NewRecorder()
	handler.ServeHTTP(wExt, reqExt)
	if wExt.Code != http.StatusOK {
		t.Fatalf("esperava 200 para extensão, obteve %d", wExt.Code)
	}
	if wExt.Header().Get("Access-Control-Allow-Origin") != extOrigin {
		t.Fatalf("esperava Access-Control-Allow-Origin: %s, obteve %s", extOrigin, wExt.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestSecurityUnlockRateLimiting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	v, err := vault.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	defer os.Remove(path)

	if err := v.Create("senha-mestra-forte"); err != nil {
		t.Fatal(err)
	}

	srv := New(v)
	defer srv.Close()
	handler := srv.Handler()

	// 5 tentativas erradas
	for i := 1; i <= 5; i++ {
		body, _ := json.Marshal(map[string]string{"password": "senha-errada"})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17890/api/vault/unlock", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if i < 5 {
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("tentativa %d esperava 401, obteve %d", i, w.Code)
			}
		}
	}

	// 6ª tentativa imediata deve receber 429 Too Many Requests
	body, _ := json.Marshal(map[string]string{"password": "senha-mestra-forte"})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17890/api/vault/unlock", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("esperava 429 Too Many Requests após 5 falhas consecutivas, obteve %d: %s", w.Code, w.Body.String())
	}
}

func TestSecurityAutoLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	v, err := vault.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	defer os.Remove(path)

	if err := v.Create("senha-mestra-forte"); err != nil {
		t.Fatal(err)
	}

	srv := New(v)
	defer srv.Close()

	if !v.IsUnlocked() {
		t.Fatal("esperava cofre desbloqueado após Create")
	}

	// Configura timeout de inatividade para 50ms para o teste
	srv.SetInactivityTimeout(50 * time.Millisecond)

	// Espera o tempo expirar
	time.Sleep(250 * time.Millisecond)

	// O loop de autolock deve ter bloqueado o cofre
	if v.IsUnlocked() {
		t.Fatal("esperava cofre bloqueado após timeout de inatividade")
	}
}
