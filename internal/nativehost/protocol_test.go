package nativehost

import (
	"bytes"
	"encoding/binary"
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

func TestChallengeMACRejectsWrongSecretAndReplayShape(t *testing.T) {
	nonce, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	secretA, _ := NewSecret()
	secretB, _ := NewSecret()
	mac, err := ChallengeMAC(secretA, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyMAC(secretA, nonce, mac) {
		t.Fatal("MAC correto deveria verificar")
	}
	if VerifyMAC(secretB, nonce, mac) {
		t.Fatal("MAC de outro segredo não pode verificar")
	}
	if VerifyMAC(secretA, nonce+"x", mac) {
		t.Fatal("MAC de outro nonce não pode verificar")
	}
	if _, err := ChallengeMAC("não-hex", nonce); err == nil {
		t.Fatal("segredo não hexadecimal deveria falhar")
	}
}
