package vault

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/joaosantiago/localpass/internal/crypto"
	_ "modernc.org/sqlite"
)

type Vault struct {
	path string
	db   *sql.DB
	key  []byte
	mu   sync.RWMutex
}

func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "LocalPass", "vault.db"), nil
}

func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func Open(path string) (*Vault, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	// Configurações do SQLite:
	// - journal_mode=WAL: leitores não bloqueiam escritores e vice-versa
	// - busy_timeout=5000: aguarda até 5 segundos caso haja concorrência em vez de falhar com SQLITE_BUSY
	// - foreign_keys=1: integridade referencial
	// - synchronous=NORMAL: performance otimizada e segura no modo WAL
	dsn := fmt.Sprintf("%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Limitar a 1 conexão serializa as operações em nível de processo e elimina concorrência destrutiva de arquivo
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}

	// Forçar pragmas para garantir aplicação independente do driver
	_, _ = db.Exec("PRAGMA journal_mode = WAL;")
	_, _ = db.Exec("PRAGMA busy_timeout = 5000;")
	_, _ = db.Exec("PRAGMA synchronous = NORMAL;")
	_, _ = db.Exec("PRAGMA foreign_keys = ON;")

	v := &Vault{path: path, db: db}
	if err := v.initSchema(); err != nil {
		db.Close()
		return nil, err
	}

	_ = os.Chmod(path, 0600)
	_ = os.Chmod(path+"-wal", 0600)
	_ = os.Chmod(path+"-shm", 0600)
	return v, nil
}

func (v *Vault) Close() error {
	v.Lock()
	return v.db.Close()
}

func (v *Vault) IsUnlocked() bool {
	v.mu.RLock()
	ok := v.key != nil
	v.mu.RUnlock()
	return ok
}

func (v *Vault) Path() string {
	return v.path
}

func (v *Vault) initSchema() error {
	_, err := v.db.Exec(`
		CREATE TABLE IF NOT EXISTS meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS items (
			id TEXT PRIMARY KEY,
			type TEXT NOT NULL,
			title TEXT NOT NULL,
			payload BLOB NOT NULL,
			updated_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_items_title ON items(title);
	`)
	return err
}

// EnsureSchema makes sure the meta/items tables exist for an existing vault file.
// It is safe to call on every Open.
func (v *Vault) EnsureSchema() error {
	return v.initSchema()
}

// SetMeta stores a non-secret, plaintext value used for local configuration
// (for example the paired extension origin). Items themselves are always encrypted.
func (v *Vault) SetMeta(key, value string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

func (v *Vault) GetMeta(key string) (string, error) {
	if err := v.EnsureSchema(); err != nil {
		return "", err
	}
	return v.metaString(key)
}

func (v *Vault) DeleteMeta(key string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`DELETE FROM meta WHERE key = ?`, key)
	return err
}

func (v *Vault) Create(masterPassword string) error {
	if len(masterPassword) < 12 {
		return errors.New("use pelo menos 12 caracteres na senha mestra")
	}
	var count int
	if err := v.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'`).Scan(&count); err == nil && count > 0 {
		var k string
		if err := v.db.QueryRow(`SELECT value FROM meta WHERE key='salt'`).Scan(&k); err == nil && k != "" {
			return errors.New("cofre já existe")
		}
	}
	if err := v.initSchema(); err != nil {
		return err
	}
	salt, err := crypto.NewSalt()
	if err != nil {
		return err
	}
	params := crypto.DefaultKDFParams()
	key := crypto.DeriveKey(masterPassword, salt, params)
	verifier, err := crypto.MakeVerifierBlob(key)
	if err != nil {
		return err
	}
	paramsJSON, _ := json.Marshal(params)
	tx, err := v.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	set := func(k, val string) error {
		_, e := tx.Exec(`INSERT OR REPLACE INTO meta(key, value) VALUES(?, ?)`, k, val)
		return e
	}
	if err := set("salt", crypto.EncodeSalt(salt)); err != nil {
		return err
	}
	if err := set("kdf", string(paramsJSON)); err != nil {
		return err
	}
	if err := set("verifier", crypto.EncodeBlob(verifier)); err != nil {
		return err
	}
	if err := set("created_at", fmt.Sprintf("%d", time.Now().Unix())); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	v.mu.Lock()
	v.key = key
	v.mu.Unlock()
	return nil
}

func (v *Vault) Unlock(masterPassword string) error {
	saltStr, err := v.metaString("salt")
	if err != nil {
		return errors.New("cofre não configurado")
	}
	salt, err := crypto.DecodeSalt(saltStr)
	if err != nil {
		return err
	}
	paramsJSON, err := v.metaString("kdf")
	if err != nil {
		return err
	}
	var params crypto.KDFParams
	if err := json.Unmarshal([]byte(paramsJSON), &params); err != nil {
		return err
	}
	verifierStr, err := v.metaString("verifier")
	if err != nil {
		return err
	}
	verifierBlob, err := crypto.DecodeBlob(verifierStr)
	if err != nil {
		return err
	}
	key := crypto.DeriveKey(masterPassword, salt, params)
	if err := crypto.CheckKey(key, verifierBlob); err != nil {
		return err
	}
	v.mu.Lock()
	v.key = key
	v.mu.Unlock()
	_ = v.MigrateLegacyTitles()
	return nil
}

// VerifyPassword checks the master password against the stored verifier without
// unlocking or replacing the in-memory key. It is used for step-up reauthentication.
func (v *Vault) VerifyPassword(masterPassword string) error {
	saltStr, err := v.metaString("salt")
	if err != nil {
		return errors.New("cofre não configurado")
	}
	salt, err := crypto.DecodeSalt(saltStr)
	if err != nil {
		return err
	}
	paramsJSON, err := v.metaString("kdf")
	if err != nil {
		return err
	}
	var params crypto.KDFParams
	if err := json.Unmarshal([]byte(paramsJSON), &params); err != nil {
		return err
	}
	verifierStr, err := v.metaString("verifier")
	if err != nil {
		return err
	}
	verifierBlob, err := crypto.DecodeBlob(verifierStr)
	if err != nil {
		return err
	}
	key := crypto.DeriveKey(masterPassword, salt, params)
	defer crypto.Zeroize(key)
	return crypto.CheckKey(key, verifierBlob)
}

func (v *Vault) Lock() {
	v.mu.Lock()
	if v.key != nil {
		crypto.Zeroize(v.key)
		v.key = nil
	}
	v.mu.Unlock()
}

func (v *Vault) metaString(key string) (string, error) {
	var val string
	err := v.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&val)
	return val, err
}

func (v *Vault) requireKey() ([]byte, error) {
	v.mu.RLock()
	key := v.key
	v.mu.RUnlock()
	if key == nil {
		return nil, errors.New("cofre bloqueado")
	}
	return key, nil
}

type encryptedEnvelope struct {
	Version int             `json:"_v"`
	Title   string          `json:"_title"`
	Payload json.RawMessage `json:"_payload"`
}

func (v *Vault) encryptItemPayload(title string, payload interface{}) ([]byte, error) {
	key, err := v.requireKey()
	if err != nil {
		return nil, err
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	env := encryptedEnvelope{
		Version: 2,
		Title:   title,
		Payload: rawPayload,
	}
	rawEnv, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	return crypto.Encrypt(key, rawEnv)
}

func (v *Vault) decryptItemPayload(blob []byte, fallbackTitle string, dest interface{}) (string, error) {
	key, err := v.requireKey()
	if err != nil {
		return "", err
	}
	raw, err := crypto.Decrypt(key, blob)
	if err != nil {
		return "", err
	}
	var env encryptedEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && (env.Version >= 2 || env.Title != "") {
		if dest != nil && len(env.Payload) > 0 {
			if err := json.Unmarshal(env.Payload, dest); err != nil {
				return "", err
			}
		}
		return env.Title, nil
	}
	// Fallback para payloads legados v1
	if dest != nil {
		if err := json.Unmarshal(raw, dest); err != nil {
			return "", err
		}
	}
	return fallbackTitle, nil
}

func (v *Vault) encryptPayload(payload interface{}) ([]byte, error) {
	return v.encryptItemPayload("", payload)
}

func (v *Vault) decryptPayload(blob []byte, dest interface{}) error {
	_, err := v.decryptItemPayload(blob, "", dest)
	return err
}

func (v *Vault) inspectItemPayload(itemType ItemType, blob []byte, fallbackTitle string) (string, bool, error) {
	switch itemType {
	case TypeTOTP:
		var p TOTPPayload
		title, err := v.decryptItemPayload(blob, fallbackTitle, &p)
		return title, true, err
	case TypeSite:
		var p SitePayload
		title, err := v.decryptItemPayload(blob, fallbackTitle, &p)
		if err != nil {
			return "", false, err
		}
		hasTotp := false
		for _, acc := range p.Accounts {
			if strings.TrimSpace(acc.TOTP) != "" {
				hasTotp = true
				break
			}
		}
		return title, hasTotp, nil
	default:
		title, err := v.decryptItemPayload(blob, fallbackTitle, nil)
		return title, false, err
	}
}

func (v *Vault) List(search string) ([]ItemSummary, error) {
	if _, err := v.requireKey(); err != nil {
		return nil, err
	}
	q := `SELECT id, type, title, payload, updated_at FROM items ORDER BY updated_at DESC`
	rows, err := v.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	search = strings.ToLower(strings.TrimSpace(search))
	out := make([]ItemSummary, 0)
	for rows.Next() {
		var s ItemSummary
		var dbTitle string
		var blob []byte
		var ts int64
		if err := rows.Scan(&s.ID, &s.Type, &dbTitle, &blob, &ts); err != nil {
			return nil, err
		}
		s.UpdatedAt = time.Unix(ts, 0)
		title, hasTotp, err := v.inspectItemPayload(s.Type, blob, dbTitle)
		if err != nil {
			continue
		}
		s.Title = title
		s.HasTOTP = hasTotp
		if search != "" && !strings.Contains(strings.ToLower(s.Title), search) {
			continue
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (v *Vault) Get(id string) (*Item, error) {
	if _, err := v.requireKey(); err != nil {
		return nil, err
	}
	var item Item
	var dbTitle string
	var blob []byte
	var ts int64
	err := v.db.QueryRow(`SELECT type, title, payload, updated_at FROM items WHERE id = ?`, id).
		Scan(&item.Type, &dbTitle, &blob, &ts)
	if err == sql.ErrNoRows {
		return nil, errors.New("item não encontrado")
	}
	if err != nil {
		return nil, err
	}
	item.ID = id
	item.UpdatedAt = time.Unix(ts, 0)
	switch item.Type {
	case TypePassword:
		var p PasswordPayload
		title, err := v.decryptItemPayload(blob, dbTitle, &p)
		if err != nil {
			return nil, err
		}
		item.Title = title
		item.Password = &p
	case TypeNote:
		var p NotePayload
		title, err := v.decryptItemPayload(blob, dbTitle, &p)
		if err != nil {
			return nil, err
		}
		item.Title = title
		item.Note = &p
	case TypeTOTP:
		var p TOTPPayload
		title, err := v.decryptItemPayload(blob, dbTitle, &p)
		if err != nil {
			return nil, err
		}
		item.Title = title
		item.TOTP = &p
	case TypeSite:
		var p SitePayload
		title, err := v.decryptItemPayload(blob, dbTitle, &p)
		if err != nil {
			return nil, err
		}
		item.Title = title
		item.Site = &p
	default:
		return nil, fmt.Errorf("tipo desconhecido: %s", item.Type)
	}
	return &item, nil
}

func (v *Vault) Save(item *Item) error {
	if item.Title == "" {
		return errors.New("título obrigatório")
	}
	if item.ID == "" {
		item.ID = uuid.NewString()
	}
	var payload interface{}
	switch item.Type {
	case TypePassword:
		if item.Password == nil {
			return errors.New("dados de senha ausentes")
		}
		payload = item.Password
	case TypeNote:
		if item.Note == nil {
			return errors.New("dados da nota ausentes")
		}
		payload = item.Note
	case TypeTOTP:
		if item.TOTP == nil {
			return errors.New("dados do 2FA ausentes")
		}
		payload = item.TOTP
	case TypeSite:
		if item.Site == nil || len(item.Site.Accounts) == 0 {
			return errors.New("site sem contas")
		}
		item.Site.Accounts, _ = DedupAccounts(item.Site.Accounts)
		if len(item.Site.Accounts) == 0 {
			return errors.New("site sem contas")
		}
		payload = item.Site
	default:
		return fmt.Errorf("tipo inválido: %s", item.Type)
	}
	blob, err := v.encryptItemPayload(item.Title, payload)
	if err != nil {
		return err
	}
	return v.upsert(item, blob)
}

func (v *Vault) upsert(item *Item, blob []byte) error {
	ts := time.Now().Unix()
	// Garante que updatedAt avança mesmo em duas gravações no mesmo segundo.
	// Isso é usado como versão otimista para detectar conflitos no PUT.
	var prev int64
	if err := v.db.QueryRow(`SELECT updated_at FROM items WHERE id = ?`, item.ID).Scan(&prev); err == nil {
		if ts <= prev {
			ts = prev + 1
		}
	}
	_, err := v.db.Exec(`
		INSERT INTO items(id, type, title, payload, updated_at) VALUES(?, ?, '', ?, ?)
		ON CONFLICT(id) DO UPDATE SET type=excluded.type, title='', payload=excluded.payload, updated_at=excluded.updated_at
	`, item.ID, item.Type, blob, ts)
	item.UpdatedAt = time.Unix(ts, 0)
	return err
}

func (v *Vault) MigrateLegacyTitles() error {
	if !v.IsUnlocked() {
		return errors.New("cofre bloqueado")
	}
	rows, err := v.db.Query(`SELECT id, type, title, payload FROM items WHERE title != ''`)
	if err != nil {
		return err
	}
	defer rows.Close()

	type toUpdate struct {
		id      string
		newBlob []byte
	}
	var updates []toUpdate

	for rows.Next() {
		var id string
		var itemType ItemType
		var dbTitle string
		var blob []byte
		if err := rows.Scan(&id, &itemType, &dbTitle, &blob); err != nil {
			continue
		}
		var payload interface{}
		switch itemType {
		case TypePassword:
			var p PasswordPayload
			title, err := v.decryptItemPayload(blob, dbTitle, &p)
			if err != nil {
				continue
			}
			dbTitle = title
			payload = &p
		case TypeNote:
			var p NotePayload
			title, err := v.decryptItemPayload(blob, dbTitle, &p)
			if err != nil {
				continue
			}
			dbTitle = title
			payload = &p
		case TypeTOTP:
			var p TOTPPayload
			title, err := v.decryptItemPayload(blob, dbTitle, &p)
			if err != nil {
				continue
			}
			dbTitle = title
			payload = &p
		case TypeSite:
			var p SitePayload
			title, err := v.decryptItemPayload(blob, dbTitle, &p)
			if err != nil {
				continue
			}
			dbTitle = title
			payload = &p
		default:
			continue
		}
		newBlob, err := v.encryptItemPayload(dbTitle, payload)
		if err != nil {
			continue
		}
		updates = append(updates, toUpdate{id: id, newBlob: newBlob})
	}
	_ = rows.Close()

	if len(updates) > 0 {
		tx, err := v.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		stmt, err := tx.Prepare(`UPDATE items SET title = '', payload = ? WHERE id = ?`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, u := range updates {
			if _, err := stmt.Exec(u.newBlob, u.id); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	return nil
}

func (v *Vault) Delete(id string) error {
	if _, err := v.requireKey(); err != nil {
		return err
	}
	res, err := v.db.Exec(`DELETE FROM items WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("item não encontrado")
	}
	return nil
}

func (v *Vault) Initialized() bool {
	salt, err := v.metaString("salt")
	return err == nil && salt != ""
}
