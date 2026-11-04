package vault

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpsertSiteAccount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	v, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	defer os.Remove(path)

	if err := v.Create("senha-mestra-teste"); err != nil {
		t.Fatal(err)
	}

	// 1. Inserir nova conta para github.com
	item, err := v.UpsertSiteAccount("github.com", "https://github.com/login", "user1", "pass1", "GitHub")
	if err != nil {
		t.Fatalf("upsert initial failed: %v", err)
	}
	if item.Site == nil || len(item.Site.Accounts) != 1 {
		t.Fatalf("expected 1 account, got %v", item.Site)
	}
	if item.Site.Accounts[0].Password != "pass1" {
		t.Fatalf("expected pass1, got %s", item.Site.Accounts[0].Password)
	}

	// 2. Atualizar senha da mesma conta user1
	itemUpdated, err := v.UpsertSiteAccount("github.com", "https://github.com/login", "user1", "newpass", "")
	if err != nil {
		t.Fatalf("upsert update failed: %v", err)
	}
	if len(itemUpdated.Site.Accounts) != 1 {
		t.Fatalf("expected 1 account after update, got %d", len(itemUpdated.Site.Accounts))
	}
	if itemUpdated.Site.Accounts[0].Password != "newpass" {
		t.Fatalf("expected newpass, got %s", itemUpdated.Site.Accounts[0].Password)
	}

	// 3. Adicionar segunda conta user2 no mesmo site
	item2, err := v.UpsertSiteAccount("github.com", "https://github.com/login", "user2", "pass2", "GitHub Trabalho")
	if err != nil {
		t.Fatalf("upsert 2nd account failed: %v", err)
	}
	if len(item2.Site.Accounts) != 2 {
		t.Fatalf("expected 2 accounts, got %d", len(item2.Site.Accounts))
	}
}
