package bitwarden

import (
	"testing"

	"github.com/joaosantiago/localpass/internal/vault"
)

func TestParseGroupsByDomain(t *testing.T) {
	raw := `{
		"encrypted": false,
		"items": [
			{
				"type": 1,
				"name": "GitHub pessoal",
				"login": {
					"username": "a",
					"password": "1",
					"totp": "JBSWY3DPEHPK3PXP",
					"uris": [{"uri": "https://github.com/login"}]
				}
			},
			{
				"type": 1,
				"name": "GitHub trabalho",
				"login": {
					"username": "b",
					"password": "2",
					"uris": [{"uri": "https://www.github.com"}]
				}
			},
			{
				"type": 2,
				"name": "Segredo",
				"notes": "texto",
				"secureNote": {}
			}
		]
	}`
	items, res, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if res.Sites != 1 || res.Accounts != 2 || res.Notes != 1 {
		t.Fatalf("counts: %+v", res)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 vault items, got %d", len(items))
	}
	var site *vault.Item
	for i := range items {
		if items[i].Type == vault.TypeSite {
			site = &items[i]
			break
		}
	}
	if site == nil || site.Site == nil || len(site.Site.Accounts) != 2 {
		t.Fatalf("site: %+v", site)
	}
	if site.Site.Accounts[0].TOTP == "" {
		t.Fatal("expected totp on first account")
	}
	if site.Site.Domain != "github.com" {
		t.Fatalf("domain %q", site.Site.Domain)
	}
}

func TestParseDropsDuplicateLogins(t *testing.T) {
	raw := `{
		"encrypted": false,
		"items": [
			{"type": 1, "name": "A", "login": {"username": "dev", "password": "1", "uris": [{"uri": "https://github.com"}]}},
			{"type": 1, "name": "B", "notes": "extra", "login": {"username": "dev", "password": "1", "totp": "JBSWY3DPEHPK3PXP", "uris": [{"uri": "https://github.com/settings"}]}}
		]
	}`
	items, res, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if res.Duplicates != 1 || res.Accounts != 1 {
		t.Fatalf("counts %+v", res)
	}
	if len(items[0].Site.Accounts) != 1 || items[0].Site.Accounts[0].TOTP == "" {
		t.Fatalf("account %+v", items[0].Site.Accounts)
	}
}

func TestParseEncryptedRejected(t *testing.T) {
	_, _, err := Parse([]byte(`{"encrypted": true, "items": []}`))
	if err == nil {
		t.Fatal("expected error")
	}
}
