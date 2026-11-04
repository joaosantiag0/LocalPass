package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/joaosantiago/localpass/internal/vault"
)

func TestExtensionSaveAndMatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	v, err := vault.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	defer os.Remove(path)

	if err := v.Create("senha-mestra-teste"); err != nil {
		t.Fatal(err)
	}

	srv := New(v)
	token := srv.issueToken()

	// 1. Salvar conta via extensão
	savePayload := map[string]string{
		"url":      "https://github.com/login",
		"domain":   "github.com",
		"username": "usuario@teste.com",
		"password": "minhasenha123",
		"label":    "GitHub",
	}
	body, _ := json.Marshal(savePayload)
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:17890/api/extension/save", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on save, got %d: %s", w.Code, w.Body.String())
	}

	// 2. Verificar se o match retorna a credencial
	matchReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:17890/api/extension/match?url=https://github.com/session", nil)
	matchReq.Header.Set("Authorization", "Bearer "+token)
	wMatch := httptest.NewRecorder()

	srv.Handler().ServeHTTP(wMatch, matchReq)
	if wMatch.Code != http.StatusOK {
		t.Fatalf("expected 200 on match, got %d: %s", wMatch.Code, wMatch.Body.String())
	}

	var creds []extensionCredential
	if err := json.NewDecoder(wMatch.Body).Decode(&creds); err != nil {
		t.Fatal(err)
	}
	if len(creds) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(creds))
	}
	if creds[0].Username != "usuario@teste.com" || creds[0].Password != "minhasenha123" {
		t.Fatalf("unexpected creds: %+v", creds[0])
	}
}
