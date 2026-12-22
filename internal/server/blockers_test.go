package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/joaosantiago/localpass/internal/nativehost"
	"github.com/joaosantiago/localpass/internal/vault"
)

func siteBody(title, domain, url, username, password, totp string) map[string]interface{} {
	return map[string]interface{}{
		"type":  "site",
		"title": title,
		"site": map[string]interface{}{
			"domain": domain,
			"url":    url,
			"accounts": []map[string]string{{
				"label":    "Conta",
				"username": username,
				"password": password,
				"totp":     totp,
			}},
		},
	}
}

// A1: POST /api/items exige step-up, nunca aceita id do cliente e não
// sobrescreve item existente.
func TestPostItemsRequiresStepUpAndServerGeneratedID(t *testing.T) {
	env := newTestEnv(t)
	body := siteBody("Example", "example.com", "https://example.com", "user", "pw", "")

	w := env.do(http.MethodPost, "/api/items", body, env.dashboardHeaders(""))
	if w.Code != http.StatusForbidden {
		t.Fatalf("POST sem step-up: esperava 403, obteve %d: %s", w.Code, w.Body.String())
	}

	stepUp := env.stepUp()
	w = env.do(http.MethodPost, "/api/items", body, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusOK {
		t.Fatalf("POST com step-up: %d %s", w.Code, w.Body.String())
	}
	var created map[string]interface{}
	decodeJSON(t, w, &created)
	id, _ := created["id"].(string)
	if id == "" {
		t.Fatal("servidor não gerou id")
	}

	// POST com id existente é recusado e não altera o item.
	overwrite := siteBody("Hijacked", "example.com", "https://example.com", "user", "nova-senha", "")
	overwrite["id"] = id
	w = env.do(http.MethodPost, "/api/items", overwrite, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusConflict && w.Code != http.StatusBadRequest {
		t.Fatalf("POST com id existente: esperava 409/400, obteve %d: %s", w.Code, w.Body.String())
	}
	after := env.getMap("/api/items/" + id)
	if after["title"] != "Example" {
		t.Fatalf("item foi sobrescrito por POST: %v", after["title"])
	}
	acc := after["site"].(map[string]interface{})["accounts"].([]interface{})[0].(map[string]interface{})
	if acc["password"] != "pw" {
		t.Fatalf("senha foi alterada por POST: %v", acc["password"])
	}

	// POST com id novo/inventado também é recusado (servidor gera o id).
	unknown := siteBody("Other", "other.com", "https://other.com", "u", "p", "")
	unknown["id"] = "id-inventado"
	w = env.do(http.MethodPost, "/api/items", unknown, env.dashboardHeaders(stepUp))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("POST com id inventado: esperava 400, obteve %d: %s", w.Code, w.Body.String())
	}
}

// A2: rotas destrutivas/sensíveis exigem step-up.
func TestSensitiveMutationsRequireStepUp(t *testing.T) {
	// Evita tocar no autostart real do usuário durante o teste.
	t.Setenv("HOME", t.TempDir())
	env := newTestEnv(t)

	export := map[string]interface{}{"items": []interface{}{}}
	routes := []struct {
		path string
		body interface{}
	}{
		{"/api/import/bitwarden", export},
		{"/api/vault/merge-by-domain", map[string]string{}},
		{"/api/vault/dedup", map[string]string{}},
		{"/api/devices/pair/code", map[string]string{}},
		{"/api/autostart", map[string]interface{}{"enable": false}},
	}

	for _, route := range routes {
		w := env.do(http.MethodPost, route.path, route.body, env.dashboardHeaders(""))
		if w.Code != http.StatusForbidden {
			t.Fatalf("%s sem step-up: esperava 403, obteve %d: %s", route.path, w.Code, w.Body.String())
		}
	}

	stepUp := env.stepUp()
	for _, route := range routes {
		w := env.do(http.MethodPost, route.path, route.body, env.dashboardHeaders(stepUp))
		if w.Code == http.StatusForbidden {
			t.Fatalf("%s com step-up: 403 inesperado: %s", route.path, w.Body.String())
		}
		if w.Code >= 500 {
			t.Fatalf("%s com step-up: erro inesperado %d: %s", route.path, w.Code, w.Body.String())
		}
	}
}

func importPayload(t *testing.T, items ...map[string]interface{}) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]interface{}{"items": items})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func loginItem(name, uri string) map[string]interface{} {
	login := map[string]interface{}{
		"username": "user",
		"password": "pw",
		"uris":     []map[string]string{{"uri": uri}},
	}
	return map[string]interface{}{"type": 1, "name": name, "login": login}
}

// A3: import valida cada item, rejeita schemes não-HTTP e grava os válidos.
func TestImportValidatesItemsAndRejectsAndroidApp(t *testing.T) {
	env := newTestEnv(t)
	bytesBody := importPayload(t,
		loginItem("Example", "https://example.com/login"),
		loginItem("Android", "androidapp://com.example.app"),
	)
	w := env.doRaw(http.MethodPost, "/api/import/bitwarden", bytesBody, env.dashboardHeaders(env.stepUp()))
	if w.Code != http.StatusOK {
		t.Fatalf("import: %d %s", w.Code, w.Body.String())
	}
	var result map[string]interface{}
	decodeJSON(t, w, &result)
	if result["saved"] != float64(1) {
		t.Fatalf("esperava 1 item válido salvo, obteve %v (%s)", result["saved"], w.Body.String())
	}
	if result["failed"] != float64(1) {
		t.Fatalf("esperava 1 item inválido reportado, obteve %v", result["failed"])
	}
	listRaw := env.do(http.MethodGet, "/api/items", nil, env.dashboardHeaders(""))
	var items []vault.ItemSummary
	decodeJSON(t, listRaw, &items)
	if len(items) != 1 {
		t.Fatalf("androidapp:// não pode ser gravado; itens: %d", len(items))
	}

	// Import só com item inválido não grava nada.
	env2 := newTestEnv(t)
	bad := importPayload(t, loginItem("Android", "androidapp://com.example"))
	w = env2.doRaw(http.MethodPost, "/api/import/bitwarden", bad, env2.dashboardHeaders(env2.stepUp()))
	if w.Code != http.StatusOK {
		t.Fatalf("import inválido: %d %s", w.Code, w.Body.String())
	}
	decodeJSON(t, w, &result)
	if result["saved"] != float64(0) {
		t.Fatalf("import inválido gravou itens: %v", result["saved"])
	}
	listRaw = env2.do(http.MethodGet, "/api/items", nil, env2.dashboardHeaders(""))
	decodeJSON(t, listRaw, &items)
	if len(items) != 0 {
		t.Fatalf("import inválido deixou %d itens", len(items))
	}
}

// A3: TOTP inválido no import é rejeitado (não entra cru).
func TestImportRejectsInvalidTOTP(t *testing.T) {
	env := newTestEnv(t)
	item := map[string]interface{}{
		"type": 1,
		"name": "Bad 2FA",
		"login": map[string]interface{}{
			"username": "u",
			"password": "p",
			"totp":     "não-é-base32!",
			"uris":     []map[string]string{{"uri": "https://bad.example"}},
		},
	}
	body := importPayload(t, item)
	w := env.doRaw(http.MethodPost, "/api/import/bitwarden", body, env.dashboardHeaders(env.stepUp()))
	if w.Code != http.StatusOK {
		t.Fatalf("import TOTP inválido: %d %s", w.Code, w.Body.String())
	}
	var result map[string]interface{}
	decodeJSON(t, w, &result)
	if result["saved"] != float64(0) || result["failed"] != float64(1) {
		t.Fatalf("TOTP inválido deveria ser rejeitado com relatório: %v", result)
	}
	listRaw := env.do(http.MethodGet, "/api/items", nil, env.dashboardHeaders(""))
	var items []vault.ItemSummary
	decodeJSON(t, listRaw, &items)
	if len(items) != 0 {
		t.Fatalf("TOTP inválido foi gravado: %d itens", len(items))
	}
}

// A3: logins sem domínio não são mesclados por título.
func TestImportWithoutDomainDoesNotMergeByTitle(t *testing.T) {
	env := newTestEnv(t)
	noURI := func(name string) map[string]interface{} {
		return map[string]interface{}{
			"type":  1,
			"name":  name,
			"login": map[string]interface{}{"username": "u", "password": "p", "uris": []interface{}{}},
		}
	}
	body := importPayload(t, noURI("Reused"), noURI("Reused"))
	w := env.doRaw(http.MethodPost, "/api/import/bitwarden", body, env.dashboardHeaders(env.stepUp()))
	if w.Code != http.StatusOK {
		t.Fatalf("import sem domínio: %d %s", w.Code, w.Body.String())
	}
	var result map[string]interface{}
	decodeJSON(t, w, &result)
	if result["saved"] != float64(2) {
		t.Fatalf("dois logins sem domínio devem virar dois itens, saved=%v", result["saved"])
	}
}

// M-S1: o código de pareamento é consumido atomicamente, sem reuso em rajada.
func TestPairCodeSingleUseConcurrent(t *testing.T) {
	env := newTestEnv(t)
	w := env.do(http.MethodPost, "/api/devices/pair/code", map[string]string{}, env.dashboardHeaders(env.stepUp()))
	if w.Code != http.StatusOK {
		t.Fatalf("pair code: %d %s", w.Code, w.Body.String())
	}
	var codeRes struct {
		Code string `json:"code"`
	}
	decodeJSON(t, w, &codeRes)

	const workers = 8
	clients := make([]*nativeClient, workers)
	keys := make([]*testDeviceKey, workers)
	for i := 0; i < workers; i++ {
		clients[i] = env.startNative(t)
		clients[i].hello("")
		keys[i] = newTestDeviceKey(t)
	}
	results := make([]nativehost.Envelope, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i] = clients[i].callRaw("pair", map[string]interface{}{
				"code": codeRes.Code, "alg": keys[i].Alg, "publicKey": keys[i].PublicKey,
			})
		}(i)
	}
	close(start)
	wg.Wait()

	ok := 0
	for _, env := range results {
		if env.OK {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("código de pareamento reutilizado: %d sucessos em %d tentativas", ok, workers)
	}
}

// M-S1: unlock não deixa uma rajada paralela furar o limite de tentativas.
func TestUnlockLimiterReservesAttemptsConcurrently(t *testing.T) {
	env := newTestEnv(t)
	env.vault.Lock()

	const workers = 20
	codes := make([]int, workers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res := env.do(http.MethodPost, "/api/vault/unlock",
				map[string]string{"password": "senha-errada"}, env.dashboardHeaders(""))
			codes[i] = res.Code
		}(i)
	}
	close(start)
	wg.Wait()

	unauthorized := 0
	for _, code := range codes {
		if code == http.StatusUnauthorized {
			unauthorized++
		}
	}
	if unauthorized > maxUnlockTries {
		t.Fatalf("limite furado na rajada: %d tentativas derivadas (máx %d)", unauthorized, maxUnlockTries)
	}
	if unauthorized == 0 {
		t.Fatalf("nenhuma tentativa foi processada: %v", codes)
	}
	// Depois da rajada o limiter está travado; até a senha correta espera.
	w := env.do(http.MethodPost, "/api/vault/unlock",
		map[string]string{"password": testMaster}, env.dashboardHeaders(""))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("unlock após rajada: esperava 429, obteve %d: %s", w.Code, w.Body.String())
	}
	if env.vault.IsUnlocked() {
		t.Fatal("cofre não pode desbloquear durante o bloqueio do limiter")
	}
}

// M-S2: PUT concorrente é CAS de verdade; exatamente um vence.
func TestPutConcurrentCAS(t *testing.T) {
	env := newTestEnv(t)
	item := env.createSite("cas.com", "https://cas.com", "user", "pw", "", "")
	id := item["id"].(string)
	fresh := env.getMap("/api/items/" + id)
	stepUp := env.stepUp()

	bodyA := cloneMap(fresh)
	bodyA["title"] = "Vencedor A"
	bodyB := cloneMap(fresh)
	bodyB["title"] = "Vencedor B"

	type result struct {
		code  int
		title string
	}
	results := make([]result, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, body := range []map[string]interface{}{bodyA, bodyB} {
		wg.Add(1)
		go func(i int, body map[string]interface{}) {
			defer wg.Done()
			<-start
			res := env.do(http.MethodPut, "/api/items/"+id, body, env.dashboardHeaders(stepUp))
			results[i] = result{code: res.Code, title: body["title"].(string)}
		}(i, body)
	}
	close(start)
	wg.Wait()

	codes := []int{results[0].code, results[1].code}
	sort.Ints(codes)
	if codes[0] != http.StatusOK || codes[1] != http.StatusConflict {
		t.Fatalf("PUTs simultâneos deveriam dar 200 e 409, obtive %v", codes)
	}
	winner := ""
	for _, r := range results {
		if r.code == http.StatusOK {
			winner = r.title
		}
	}
	final := env.getMap("/api/items/" + id)
	if final["title"] != winner {
		t.Fatalf("estado final %v não corresponde ao PUT vencedor %q", final["title"], winner)
	}
}

// M-S3: lock limpa grants e código de pareamento; grant antigo não resgata.
func TestLockClearsGrantsAndPairCode(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	c, _ := env.authedNative(t)

	creds := credsFrom(t, c.callOK("match", map[string]interface{}{"origin": "https://example.com"}))
	fill := c.callOK("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	})
	grantID, _ := fill["grantId"].(string)

	pairCodeResp := env.do(http.MethodPost, "/api/devices/pair/code", map[string]string{}, env.dashboardHeaders(env.stepUp()))
	var codeRes struct {
		Code string `json:"code"`
	}
	decodeJSON(t, pairCodeResp, &codeRes)

	if w := env.do(http.MethodPost, "/api/vault/lock", map[string]string{}, env.dashboardHeaders("")); w.Code != http.StatusOK {
		t.Fatalf("lock: %d %s", w.Code, w.Body.String())
	}

	// Reabre o cofre; o grant e o código antigos continuam inválidos.
	if w := env.do(http.MethodPost, "/api/vault/unlock", map[string]string{"password": testMaster}, env.dashboardHeaders("")); w.Code != http.StatusOK {
		t.Fatalf("unlock após lock: %d %s", w.Code, w.Body.String())
	}
	if resp := c.callErr("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	}); resp.Code != "grant_invalid" {
		t.Fatalf("grant após lock: esperava grant_invalid, obteve %q", resp.Code)
	}
	c2 := env.startNative(t)
	c2.hello("")
	key := newTestDeviceKey(t)
	if resp := c2.callErr("pair", map[string]interface{}{
		"code": codeRes.Code, "alg": key.Alg, "publicKey": key.PublicKey,
	}); resp.Code != "pair_code_invalid" {
		t.Fatalf("código após lock: esperava pair_code_invalid, obteve %q", resp.Code)
	}
}

// M-S3: revogação também limpa grants emitidos.
func TestRevokeClearsGrants(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	c, deviceID := env.authedNative(t)

	creds := credsFrom(t, c.callOK("match", map[string]interface{}{"origin": "https://example.com"}))
	c.callOK("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	})

	if w := env.do(http.MethodDelete, "/api/devices/"+deviceID, nil, env.dashboardHeaders("")); w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}

	env.srv.fillMu.Lock()
	active := len(env.srv.fillGrants)
	env.srv.fillMu.Unlock()
	if active != 0 {
		t.Fatalf("revogação deixou %d grants ativos", active)
	}
}

// M-S5: revogação não confirma sucesso se a persistência falhar; a geração e
// os grants só mudam depois que o banco confirmou.
func TestDeviceRevokePersistenceFailure(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	c, deviceID := env.authedNative(t)
	creds := credsFrom(t, c.callOK("match", map[string]interface{}{"origin": "https://example.com"}))
	c.callOK("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	})
	genBefore := env.srv.currentAuthGen()

	if err := env.vault.Close(); err != nil {
		t.Fatal(err)
	}
	w := env.do(http.MethodDelete, "/api/devices/"+deviceID, nil, env.dashboardHeaders(""))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("revoke com banco fechado: esperava 500, obteve %d: %s", w.Code, w.Body.String())
	}
	if env.srv.currentAuthGen() != genBefore {
		t.Fatal("geração mudou antes de o banco confirmar a revogação")
	}
	env.srv.fillMu.Lock()
	active := len(env.srv.fillGrants)
	env.srv.fillMu.Unlock()
	if active != 1 {
		t.Fatalf("grants limpos antes de o banco confirmar a revogação: %d", active)
	}
}

// M-S6: corpo acima do limite global é recusado antes do handler.
func TestGlobalBodyLimit(t *testing.T) {
	env := newTestEnv(t)
	big := strings.Repeat("a", maxRequestBody+1024)
	payload, err := json.Marshal(map[string]string{"title": big})
	if err != nil {
		t.Fatal(err)
	}
	w := env.doRaw(http.MethodPost, "/api/items", payload, env.dashboardHeaders(env.stepUp()))
	if w.Code != http.StatusBadRequest && w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("corpo grande: esperava 400/413, obteve %d: %s", w.Code, w.Body.String())
	}
}

// helper: corpo cru (sem json.Marshal adicional), para import e limites.
func (e *testEnv) doRaw(method, path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptestRequest(e.t, method, "http://127.0.0.1:17890"+path, body)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return serve(e.handler, req)
}
