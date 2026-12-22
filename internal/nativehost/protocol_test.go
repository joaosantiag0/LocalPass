package nativehost

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte(`{"type":"hello","id":"1"}`)
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("frame diferente: %q != %q", got, payload)
	}
}

func TestFrameLargeMessage(t *testing.T) {
	// 2 MiB passa do limite prático do Chrome mas abaixo do teto do LocalPass;
	// garante que a leitura não trunca mensagens grandes.
	payload := []byte(`{"type":"match","pad":"` + strings.Repeat("a", 2<<20) + `"}`)
	var buf bytes.Buffer
	if err := WriteFrame(&buf, payload); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(payload) {
		t.Fatalf("payload truncado: %d != %d", len(got), len(payload))
	}
}

func TestFrameRejectsOversizedAndEmpty(t *testing.T) {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], MaxMessageSize+1)
	if _, err := ReadFrame(bytes.NewReader(hdr[:])); err != ErrFrameLarge {
		t.Fatalf("esperava ErrFrameLarge, obteve %v", err)
	}
	binary.LittleEndian.PutUint32(hdr[:], 0)
	if _, err := ReadFrame(bytes.NewReader(hdr[:])); err != ErrEmptyFrame {
		t.Fatalf("esperava ErrEmptyFrame, obteve %v", err)
	}
	if err := WriteFrame(&bytes.Buffer{}, nil); err != ErrEmptyFrame {
		t.Fatalf("write vazio: %v", err)
	}
}

func TestDecodeEnvelopeInvalidJSON(t *testing.T) {
	for _, raw := range []string{`{"type":`, `[]`, `{}`, `{"type":""}`} {
		if _, err := DecodeEnvelope([]byte(raw)); err == nil {
			t.Fatalf("JSON %q deveria falhar", raw)
		}
	}
	env, err := DecodeEnvelope([]byte(`{"id":"x","type":"hello","data":{"a":1}}`))
	if err != nil {
		t.Fatal(err)
	}
	if env.Type != "hello" || env.ID != "x" || string(env.Data) != `{"a":1}` {
		t.Fatalf("envelope inesperado: %+v", env)
	}
}

func TestVerifySignatureEd25519ValidInvalidAndReplayShape(t *testing.T) {
	nonce, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	derA, err := x509.MarshalPKIXPublicKey(pubA)
	if err != nil {
		t.Fatal(err)
	}
	derB, err := x509.MarshalPKIXPublicKey(pubB)
	if err != nil {
		t.Fatal(err)
	}
	pubAB64 := base64.StdEncoding.EncodeToString(derA)
	pubBB64 := base64.StdEncoding.EncodeToString(derB)

	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(privA, ChallengeMessage(nonce)))
	if !VerifySignature(AlgEd25519, pubAB64, nonce, sig) {
		t.Fatal("assinatura Ed25519 correta deveria verificar")
	}
	if VerifySignature(AlgEd25519, pubBB64, nonce, sig) {
		t.Fatal("assinatura de outra chave não pode verificar")
	}
	otherNonce, _ := NewNonce()
	if VerifySignature(AlgEd25519, pubAB64, otherNonce, sig) {
		t.Fatal("assinatura de outro nonce não pode verificar")
	}
	if VerifySignature(AlgEd25519, pubAB64, nonce, base64.StdEncoding.EncodeToString([]byte("curta"))) {
		t.Fatal("assinatura truncada não pode verificar")
	}
	if err := ValidateDevicePublicKey(AlgEd25519, "não-base64"); err == nil {
		t.Fatal("chave pública não-base64 deveria falhar")
	}
	if NormalizeDeviceAlgorithm("ed25519") != AlgEd25519 {
		t.Fatal("algoritmo Ed25519 deveria normalizar")
	}
}

func TestVerifySignatureECDSAP256FallbackRawAndDER(t *testing.T) {
	nonce, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(der)
	digest := sha256.Sum256(ChallengeMessage(nonce))

	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	// WebCrypto exporta ECDSA como r||s (P1363).
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	if !VerifySignature(AlgECDSAP256, pubB64, nonce, base64.StdEncoding.EncodeToString(raw)) {
		t.Fatal("assinatura P-256 r||s deveria verificar")
	}
	derSig, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySignature(AlgECDSAP256, pubB64, nonce, base64.StdEncoding.EncodeToString(derSig)) {
		t.Fatal("assinatura P-256 DER deveria verificar")
	}
	if VerifySignature(AlgECDSAP256, pubB64, nonce, base64.StdEncoding.EncodeToString(raw[:63])) {
		t.Fatal("assinatura truncada não pode verificar")
	}
	if VerifySignature(AlgEd25519, pubB64, nonce, base64.StdEncoding.EncodeToString(raw)) {
		t.Fatal("chave P-256 não pode ser usada como Ed25519")
	}
	if NormalizeDeviceAlgorithm("P-256") != AlgECDSAP256 {
		t.Fatal("alias P-256 deveria normalizar")
	}
}
