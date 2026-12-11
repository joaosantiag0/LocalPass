package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/joaosantiago/localpass/internal/vault"
)

const (
	testMaster  = "senha-mestra-de-teste-123"
	testOriginA = "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testOriginB = "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type testEnv struct {
	t       *testing.T
	vault   *vault.Vault
	srv     *Server
	handler http.Handler
	token   string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.db")
	v, err := vault.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	if err := v.Create(testMaster); err != nil {
		t.Fatal(err)
	}
	srv := New(v)
	t.Cleanup(srv.Close)
	return &testEnv{t: t, vault: v, srv: srv, handler: srv.Handler(), token: srv.issueToken()}
}

func (e *testEnv) do(method, path string, body interface{}, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		reader = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, "http://127.0.0.1:17890"+path, reader)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.handler.ServeHTTP(w, req)
	return w
}

func (e *testEnv) dashboardHeaders(stepUp string) map[string]string {
	h := map[string]string{
		"Authorization":      "Bearer " + e.token,
		"Origin":             "http://127.0.0.1:17890",
		"X-LocalPass-Client": "dashboard",
	}
	if stepUp != "" {
		h["X-LocalPass-Step-Up"] = stepUp
	}
	return h
}

func (e *testEnv) extHeaders(origin, token string) map[string]string {
	h := map[string]string{"Authorization": "Bearer " + token}
	if origin != "" {
		h["Origin"] = origin
	}
	return h
}

func (e *testEnv) stepUp() string {
	e.t.Helper()
	w := e.do(http.MethodPost, "/api/vault/stepup", map[string]string{"password": testMaster}, e.dashboardHeaders(""))
	if w.Code != http.StatusOK {
		e.t.Fatalf("step-up falhou: %d %s", w.Code, w.Body.String())
	}
	var res struct {
		StepUpToken string `json:"stepUpToken"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		e.t.Fatal(err)
	}
	return res.StepUpToken
}

func (e *testEnv) pairExtension(origin string) string {
	e.t.Helper()
	w := e.do(http.MethodPost, "/api/extension/pair/code", map[string]string{}, e.dashboardHeaders(e.stepUp()))
	if w.Code != http.StatusOK {
		e.t.Fatalf("pair code falhou: %d %s", w.Code, w.Body.String())
	}
	var codeRes struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &codeRes); err != nil {
		e.t.Fatal(err)
	}
	w = e.do(http.MethodPost, "/api/extension/pair", map[string]string{"code": codeRes.Code}, map[string]string{"Origin": origin})
	if w.Code != http.StatusOK {
		e.t.Fatalf("pair falhou: %d %s", w.Code, w.Body.String())
	}
	var res struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		e.t.Fatal(err)
	}
	return res.Token
}

func (e *testEnv) createSite(domain, url, username, password, totp, notes string) map[string]interface{} {
	e.t.Helper()
	body := map[string]interface{}{
		"type":  "site",
		"title": domain,
		"site": map[string]interface{}{
			"domain": domain,
			"url":    url,
			"notes":  notes,
			"accounts": []map[string]string{{
				"label":    "Conta",
				"username": username,
				"password": password,
				"totp":     totp,
				"notes":    "nota da conta",
			}},
		},
	}
	w := e.do(http.MethodPost, "/api/items", body, e.dashboardHeaders(e.stepUp()))
	if w.Code != http.StatusOK {
		e.t.Fatalf("create site falhou: %d %s", w.Code, w.Body.String())
	}
	var item map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &item); err != nil {
		e.t.Fatal(err)
	}
	return item
}

func decodeJSON(t *testing.T, w *httptest.ResponseRecorder, dest interface{}) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), dest); err != nil {
		t.Fatalf("JSON inválido (%d): %s", w.Code, w.Body.String())
	}
}

func httptestRequest(t *testing.T, method, target string, body []byte) *http.Request {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	return httptest.NewRequest(method, target, reader)
}

func serve(h http.Handler, req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
