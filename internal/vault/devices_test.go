package vault

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

// Dispositivos do esquema antigo (HMAC) são invalidados e o segredo simétrico
// sai do banco na migração: nenhuma coluna, nenhuma linha e nenhum byte do
// segredo recuperável no arquivo compactado.
func TestDevicesSchemaMigrationDropsLegacySecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.db")
	legacySecret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.Exec(`
		CREATE TABLE devices (
			id TEXT PRIMARY KEY,
			origin TEXT NOT NULL,
			name TEXT NOT NULL,
			secret TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			last_used_at INTEGER NOT NULL DEFAULT 0,
			revoked INTEGER NOT NULL DEFAULT 0
		);
		INSERT INTO devices(id, origin, name, secret, created_at, last_used_at, revoked)
		VALUES('legado', 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'Chrome antigo', ?, 1, 0, 0);
	`, legacySecret)
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}

	v, err := Open(path)
	if err != nil {
		t.Fatalf("abrir vault legado: %v", err)
	}
	defer v.Close()

	rows, err := v.db.Query(`SELECT name FROM pragma_table_info('devices')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name == "secret" {
			t.Fatal("coluna secret sobreviveu à migração")
		}
	}

	devices, err := v.ListDevices()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 0 {
		t.Fatalf("dispositivos antigos deveriam exigir re-pareamento: %+v", devices)
	}
	if _, err := v.GetDevice("legado"); err != ErrDeviceNotFound {
		t.Fatalf("dispositivo legado deveria ter sido apagado: %v", err)
	}

	for _, name := range []string{path, path + "-wal", path + "-shm"} {
		data, err := os.ReadFile(name)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(legacySecret)) {
			t.Fatalf("segredo antigo ainda recuperável em %s", name)
		}
	}
}
