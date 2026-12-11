package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCreateUnlockSaveList(t *testing.T) {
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
	if !v.IsUnlocked() {
		t.Fatal("expected unlocked")
	}

	item := &Item{
		Type:  TypePassword,
		Title: "GitHub",
		Password: &PasswordPayload{
			URL:      "https://github.com",
			Username: "user",
			Password: "secret",
		},
	}
	if err := v.Save(item); err != nil {
		t.Fatal(err)
	}

	v.Lock()
	if v.IsUnlocked() {
		t.Fatal("expected locked")
	}
	if err := v.Unlock("senha-mestra-teste"); err != nil {
		t.Fatal(err)
	}

	list, err := v.List("")
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v err %v", list, err)
	}
	if list[0].Title != "GitHub" {
		t.Fatalf("expected title GitHub, got %s", list[0].Title)
	}
	got, err := v.Get(item.ID)
	if err != nil || got.Password.Password != "secret" {
		t.Fatalf("get: %+v err %v", got, err)
	}
	if got.Title != "GitHub" {
		t.Fatalf("expected got.Title GitHub, got %s", got.Title)
	}

	// Verifica se na tabela SQLite o title está vazio (sem vazamento em texto puro)
	var rawDbTitle string
	if err := v.db.QueryRow(`SELECT title FROM items WHERE id = ?`, item.ID).Scan(&rawDbTitle); err != nil {
		t.Fatal(err)
	}
	if rawDbTitle != "" {
		t.Fatalf("esperava title vazio no banco (criptografado no payload), mas veio: %q", rawDbTitle)
	}

	if err := v.Unlock("errada"); err == nil {
		t.Fatal("expected wrong password error")
	}
}

// M-S4: Lock() zeroiza a chave enquanto leitores usam cópias feitas sob lock.
// Rode com -race para validar.
func TestConcurrentLockAndReadNoRace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.db")
	v, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	defer os.Remove(path)

	const master = "senha-mestra-teste-123"
	if err := v.Create(master); err != nil {
		t.Fatal(err)
	}
	item := &Item{
		Type:     TypePassword,
		Title:    "GitHub",
		Password: &PasswordPayload{URL: "https://github.com", Username: "user", Password: "secret"},
	}
	if err := v.Save(item); err != nil {
		t.Fatal(err)
	}

	const cycles = 8
	errCh := make(chan error, 1)
	done := make(chan struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < cycles; i++ {
			v.Lock()
			if v.IsUnlocked() {
				select {
				case errCh <- fmt.Errorf("cofre ainda desbloqueado após Lock"):
				default:
				}
			}
			if err := v.Unlock(master); err != nil {
				select {
				case errCh <- err:
				default:
				}
			}
		}
		close(done)
	}()

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
				}
				// Erros de "cofre bloqueado" são esperados durante o ciclo.
				_, _ = v.Get(item.ID)
				_, _ = v.List("")
			}
		}()
	}
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatal(err)
	default:
	}
}

func TestConcurrentReadWriteNoLock(t *testing.T) {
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

	const workers = 10
	errCh := make(chan error, workers*2)

	// Concorrentemente escreve e lê sem gerar database is locked
	for i := 0; i < workers; i++ {
		idx := i
		go func() {
			_, err := v.UpsertSiteAccount("site.com", "https://site.com", fmt.Sprintf("user%d", idx), "pass", "Site")
			errCh <- err
		}()
		go func() {
			_, err := v.List("")
			errCh <- err
		}()
	}

	for i := 0; i < workers*2; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("erro em operação concorrente: %v", err)
		}
	}
}
