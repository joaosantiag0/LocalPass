package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/joaosantiago/localpass/internal/nativehost"
)

// shortSocketPath evita o limite de 104 bytes do sun_path no macOS (t.TempDir
// inclui o nome do teste e estoura o limite em alguns casos).
func shortSocketPath(t *testing.T) string {
	t.Helper()
	f, err := os.CreateTemp("", "lp-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	path := f.Name()
	_ = f.Close()
	_ = os.Remove(path)
	t.Cleanup(func() { _ = os.Remove(path) })
	return path
}

// nativeClient fala o protocolo length-prefixed direto com o socket do daemon.
type nativeClient struct {
	t      *testing.T
	conn   net.Conn
	seq    int
	origin string
}

func (e *testEnv) startNative(t *testing.T) *nativeClient {
	t.Helper()
	if e.srv.envExtOrigin == "" {
		e.srv.envExtOrigin = testOriginA
	}
	path := shortSocketPath(t)
	ln, err := e.srv.ListenUnix(path)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	go e.srv.ServeNative(ln)
	t.Cleanup(func() { _ = ln.Close() })
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatalf("dial nativo: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &nativeClient{t: t, conn: conn, origin: e.srv.expectedExtensionOrigin()}
}

func (c *nativeClient) callRaw(typ string, data interface{}) nativehost.Envelope {
	c.t.Helper()
	c.seq++
	msg, err := json.Marshal(map[string]interface{}{
		"id":   fmt.Sprintf("t%d", c.seq),
		"type": typ,
		"data": data,
	})
	if err != nil {
		c.t.Fatal(err)
	}
	if err := nativehost.WriteFrame(c.conn, msg); err != nil {
		c.t.Fatalf("write frame %s: %v", typ, err)
	}
	payload, err := nativehost.ReadFrame(c.conn)
	if err != nil {
		c.t.Fatalf("read frame %s: %v", typ, err)
	}
	env, err := nativehost.DecodeEnvelope(payload)
	if err != nil {
		c.t.Fatalf("decode resposta %s: %v (%s)", typ, err, payload)
	}
	return env
}

func (c *nativeClient) callOK(typ string, data interface{}) map[string]interface{} {
	c.t.Helper()
	env := c.callRaw(typ, data)
	if !env.OK {
		c.t.Fatalf("%s falhou: code=%q err=%q", typ, env.Code, env.Error)
	}
	if len(env.Data) == 0 {
		return map[string]interface{}{}
	}
	var out map[string]interface{}
	if err := json.Unmarshal(env.Data, &out); err != nil {
		c.t.Fatalf("data de %s inválido: %v", typ, err)
	}
	return out
}

func (c *nativeClient) callErr(typ string, data interface{}) nativehost.Envelope {
	c.t.Helper()
	env := c.callRaw(typ, data)
	if env.OK {
		c.t.Fatalf("%s deveria falhar, veio ok", typ)
	}
	return env
}

func (c *nativeClient) hello(deviceID string) map[string]interface{} {
	c.t.Helper()
	return c.callOK("hello", map[string]interface{}{
		"origin":   c.origin,
		"deviceId": deviceID,
		"name":     "Chrome de teste",
		"version":  1,
	})
}

// testDeviceKey simula a chave privada guardada pela extensão. O servidor só
// recebe a pública (SPKI base64), exatamente como no pareamento real.
type testDeviceKey struct {
	Alg       string
	PublicKey string
	priv      ed25519.PrivateKey
}

func newTestDeviceKey(t *testing.T) *testDeviceKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &testDeviceKey{
		Alg:       nativehost.AlgEd25519,
		PublicKey: base64.StdEncoding.EncodeToString(der),
		priv:      priv,
	}
}

func (k *testDeviceKey) sign(nonce string) string {
	sig := ed25519.Sign(k.priv, nativehost.ChallengeMessage(nonce))
	return base64.StdEncoding.EncodeToString(sig)
}

func (e *testEnv) pairDevice(t *testing.T, c *nativeClient) (deviceID string, key *testDeviceKey) {
	t.Helper()
	w := e.do("POST", "/api/devices/pair/code", map[string]string{}, e.dashboardHeaders(e.stepUp()))
	if w.Code != 200 {
		t.Fatalf("pair code: %d %s", w.Code, w.Body.String())
	}
	var codeRes struct {
		Code string `json:"code"`
	}
	decodeJSON(t, w, &codeRes)
	key = newTestDeviceKey(t)
	c.hello("")
	res := c.callOK("pair", map[string]interface{}{
		"code":      codeRes.Code,
		"name":      "Chrome de teste",
		"alg":       key.Alg,
		"publicKey": key.PublicKey,
	})
	id, _ := res["deviceId"].(string)
	if id == "" {
		t.Fatalf("pareamento sem deviceId: %+v", res)
	}
	if _, leaked := res["deviceSecret"]; leaked {
		t.Fatalf("pareamento não pode devolver segredo simétrico: %+v", res)
	}
	return id, key
}

func (c *nativeClient) authenticate(deviceID string, key *testDeviceKey) map[string]interface{} {
	c.t.Helper()
	hello := c.hello(deviceID)
	nonce, _ := hello["nonce"].(string)
	if nonce == "" {
		c.t.Fatal("hello sem nonce")
	}
	return c.callOK("auth", map[string]interface{}{
		"deviceId":  deviceID,
		"nonce":     nonce,
		"signature": key.sign(nonce),
	})
}

// authedNative pareia um dispositivo e devolve um cliente já autenticado.
func (e *testEnv) authedNative(t *testing.T) (*nativeClient, string) {
	t.Helper()
	c := e.startNative(t)
	id, key := e.pairDevice(t, c)
	c.authenticate(id, key)
	return c, id
}

func credsFrom(t *testing.T, data map[string]interface{}) []extensionCredential {
	t.Helper()
	raw, err := json.Marshal(data["creds"])
	if err != nil {
		t.Fatal(err)
	}
	var creds []extensionCredential
	if err := json.Unmarshal(raw, &creds); err != nil {
		t.Fatal(err)
	}
	return creds
}
