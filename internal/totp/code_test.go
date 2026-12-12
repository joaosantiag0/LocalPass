package totp

import (
	"strings"
	"testing"
	"time"
)

func TestNormalizeSecret(t *testing.T) {
	valid, err := NormalizeSecret("jbswy3dpehpk3pxp")
	if err != nil || valid != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("normalização simples: %q %v", valid, err)
	}

	uri := "otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=6&period=30&algorithm=SHA1"
	valid, err = NormalizeSecret(uri)
	if err != nil || valid != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("otpauth válido: %q %v", valid, err)
	}

	cases := []struct {
		raw  string
		want string
	}{
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8", "dígitos"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=60", "período"},
		{"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256", "algoritmo"},
		{"otpauth://totp/x?issuer=y", "secret"},
		{"não-é-base32!", "Base32"},
		{"", "vazio"},
	}
	for _, tc := range cases {
		_, err := NormalizeSecret(tc.raw)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%q: esperava erro com %q, obteve %v", tc.raw, tc.want, err)
		}
	}
}

func TestGenerateKnownVector(t *testing.T) {
	// RFC 6238, SHA-1, 6 dígitos, T=59s.
	code, remaining, err := Generate("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("vetor conhecido: %s", code)
	}
	if remaining != 1 {
		t.Fatalf("remaining: %d", remaining)
	}
}
