package server

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/joaosantiago/localpass/internal/nativehost"
)

func TestNativeSocketPermissionsAndStaleSocket(t *testing.T) {
	env := newTestEnv(t)
	path := shortSocketPath(t)
	ln, err := env.srv.ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0600 {
		t.Fatalf("socket deveria ser 0600, está %o", perm)
	}
	_ = ln.Close()

	// Socket órfão (sem listener) é substituído sem intervenção.
	ln2, err := env.srv.ListenUnix(path)
	if err != nil {
		t.Fatalf("não removeu socket órfão: %v", err)
	}
	_ = ln2.Close()

	// Daemon ausente: o cliente não conecta.
	if _, err := net.DialTimeout("unix", shortSocketPath(t), 100*time.Millisecond); err == nil {
		t.Fatal("dial para socket inexistente deveria falhar")
	}
}

// O NMH responde app_offline quando o daemon não existe e não pode ser
// iniciado (caminho inválido), em vez de deixar a extensão sem resposta.
func TestNativeBridgeReportsAppOffline(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(nativehost.SocketEnv, filepath.Join(dir, "missing.sock"))
	t.Setenv(nativehost.DaemonPathEnv, filepath.Join(dir, "nao-existe"))

	var out bytes.Buffer
	if err := nativehost.RunBridge(bytes.NewReader(nil), &out); err != nil {
		t.Fatal(err)
	}
	payload, err := nativehost.ReadFrame(&out)
	if err != nil {
		t.Fatalf("bridge não escreveu frame: %v", err)
	}
	env, err := nativehost.DecodeEnvelope(payload)
	if err != nil {
		t.Fatal(err)
	}
	if env.Code != "app_offline" || env.Error == "" {
		t.Fatalf("esperava app_offline, obteve %+v", env)
	}
}

// JSON inválido no socket não derruba a conexão: responde bad_request e segue.
func TestNativeSocketInvalidJSON(t *testing.T) {
	env := newTestEnv(t)
	c := env.startNative(t)
	if err := nativehost.WriteFrame(c.conn, []byte(`{"type":`)); err != nil {
		t.Fatal(err)
	}
	payload, err := nativehost.ReadFrame(c.conn)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := nativehost.DecodeEnvelope(payload)
	if err != nil {
		t.Fatal(err)
	}
	if bad.Code != "bad_request" {
		t.Fatalf("esperava bad_request, obteve %+v", bad)
	}
	c.hello("")
}

// Revogar um dispositivo não derruba os outros.
func TestNativeRevokeOneKeepsOthers(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	c1, id1 := env.authedNative(t)
	c2, _ := env.authedNative(t)

	c1.callOK("match", map[string]interface{}{"origin": "https://example.com"})
	c2.callOK("match", map[string]interface{}{"origin": "https://example.com"})

	w := env.do("DELETE", "/api/devices/"+id1, nil, env.dashboardHeaders(""))
	if w.Code != 200 {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
	if resp := c1.callErr("match", map[string]interface{}{"origin": "https://example.com"}); resp.Code != "device_revoked" {
		t.Fatalf("dispositivo revogado ainda age: %q", resp.Code)
	}
	c2.callOK("match", map[string]interface{}{"origin": "https://example.com"})
}

// Lock durante o unlock em voo não pode deixar o cofre aberto.
func TestNativeUnlockLostToLockGeneration(t *testing.T) {
	env := newTestEnv(t)
	c, _ := env.authedNative(t)
	c.callOK("lock", map[string]interface{}{})

	env.srv.testHookMu.Lock()
	env.srv.testAfterUnlock = func() {
		// Simula lock/revogação no meio da derivação.
		env.srv.clearEphemeralState()
	}
	env.srv.testHookMu.Unlock()

	resp := c.callErr("unlock", map[string]interface{}{"password": testMaster})
	if resp.Code != "stale" {
		t.Fatalf("esperava stale, obteve %q", resp.Code)
	}
	if env.vault.IsUnlocked() {
		t.Fatal("unlock perdedor deixou o cofre aberto")
	}
}

// Revogação durante o pareamento apaga o dispositivo criado e falha fechado.
func TestNativePairLostToRevokeGeneration(t *testing.T) {
	env := newTestEnv(t)
	c := env.startNative(t)
	w := env.do("POST", "/api/devices/pair/code", map[string]string{}, env.dashboardHeaders(env.stepUp()))
	var codeRes struct {
		Code string `json:"code"`
	}
	decodeJSON(t, w, &codeRes)

	env.srv.testHookMu.Lock()
	env.srv.testAfterPairCreate = func() {
		env.srv.clearEphemeralState()
	}
	env.srv.testHookMu.Unlock()

	c.hello("")
	resp := c.callErr("pair", map[string]string{"code": codeRes.Code})
	if resp.Code != "stale" {
		t.Fatalf("esperava stale, obteve %q", resp.Code)
	}
	devices, err := env.vault.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 0 {
		t.Fatalf("pareamento perdedor ressuscitou dispositivo: %+v", devices)
	}
}

// Grant emitido para um dispositivo não pode ser resgatado por outro
// navegador pareado (mesmo cofre, outro DeviceID).
func TestNativeFillGrantBoundToDevice(t *testing.T) {
	env := newTestEnv(t)
	env.createSite("example.com", "https://example.com", "user", "pw-secreto", "", "")
	owner, _ := env.authedNative(t)
	other, _ := env.authedNative(t)

	creds := credsFrom(t, owner.callOK("match", map[string]interface{}{"origin": "https://example.com"}))
	fill := owner.callOK("fill.request", map[string]interface{}{
		"itemId": creds[0].ItemID, "origin": "https://example.com", "tabId": 3, "frameId": 0,
	})
	grantID, _ := fill["grantId"].(string)
	if grantID == "" {
		t.Fatalf("fill sem grantId: %+v", fill)
	}

	resp := other.callErr("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 3, "frameId": 0,
	})
	if resp.Code != "forbidden" {
		t.Fatalf("grant de outro dispositivo: esperava forbidden, obteve %q", resp.Code)
	}

	// A tentativa negada não consome o grant: o dono ainda resgata uma vez.
	secret := owner.callOK("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 3, "frameId": 0,
	})
	if secret["password"] != "pw-secreto" {
		t.Fatalf("dono não conseguiu resgatar o próprio grant: %+v", secret)
	}
}

// Grant emitido antes de um lock/revogação não vale depois (geração).
func TestNativeFillGrantStaleGeneration(t *testing.T) {
	env := newTestEnv(t)
	c, _ := env.authedNative(t)
	env.createSite("example.com", "https://example.com", "user", "pw", "", "")
	creds := credsFrom(t, c.callOK("match", map[string]interface{}{"origin": "https://example.com"}))

	oldGen := env.srv.currentAuthGen()
	grantID := "grant-de-teste"
	env.srv.fillMu.Lock()
	env.srv.fillGrants[grantID] = &fillGrant{
		DeviceID: "device-expirado", Origin: "https://example.com", TabID: 1, FrameID: 0,
		ItemID: creds[0].ItemID, Gen: oldGen,
		ExpiresAt: time.Now().Add(time.Minute),
	}
	env.srv.fillMu.Unlock()
	env.srv.bumpAuthGen()

	resp := c.callErr("fill.redeem", map[string]interface{}{
		"grantId": grantID, "origin": "https://example.com", "tabId": 1, "frameId": 0,
	})
	if resp.Code != "stale" {
		t.Fatalf("esperava stale, obteve %q", resp.Code)
	}
}

// O dashboard lista dispositivos com nome/datas e nunca serializa o segredo.
func TestNativeDevicesListMetadataOnly(t *testing.T) {
	env := newTestEnv(t)
	c, id := env.authedNative(t)
	w := env.do("GET", "/api/devices", nil, env.dashboardHeaders(""))
	if w.Code != 200 {
		t.Fatalf("devices: %d %s", w.Code, w.Body.String())
	}
	if bytes.Contains(w.Body.Bytes(), []byte("deviceSecret")) || bytes.Contains(w.Body.Bytes(), []byte(`"secret"`)) {
		t.Fatalf("lista não pode conter segredo: %s", w.Body.String())
	}
	var devices []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		CreatedAt  string `json:"createdAt"`
		LastUsedAt string `json:"lastUsedAt"`
	}
	decodeJSON(t, w, &devices)
	if len(devices) != 1 || devices[0].ID != id || devices[0].Name != "Chrome de teste" {
		t.Fatalf("dispositivos inesperados: %+v", devices)
	}
	if devices[0].CreatedAt == "" || devices[0].LastUsedAt == "" {
		t.Fatalf("faltou data de criação/último uso: %+v", devices[0])
	}
	_ = c
}
