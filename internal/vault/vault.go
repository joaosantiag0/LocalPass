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

// ErrConflict indica que o item foi alterado por outra gravação desde a
// versão usada como base (CAS por updated_at).
var ErrConflict = errors.New("item alterado em outra gravação")

type Vault struct {
	path string
	db   *sql.DB
	key  []byte
	mu   sync.RWMutex

	// schemaMu serializa a criação/migração de esquema. A migração de
	// dispositivos faz DROP/CREATE e VACUUM, que não podem correr em paralelo
	// com outra chamada de EnsureSchema.
	schemaMu sync.Mutex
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
	v.schemaMu.Lock()
	defer v.schemaMu.Unlock()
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
	if err != nil {
		return err
	}
	if err := v.ensureDevicesSchemaLocked(); err != nil {
		return err
	}
	// updated_at passou de segundos para nanossegundos para que o CAS do PUT
	// tenha precisão total. A migração é idempotente: valores já em
	// nanossegundos são maiores que 1e12.
	_, err = v.db.Exec(`UPDATE items SET updated_at = updated_at * 1000000000 WHERE updated_at > 0 AND updated_at < 1000000000000`)
	return err
}

// ensureDevicesSchemaLocked cria a tabela de dispositivos do protocolo v2
// (chave pública + algoritmo) ou migra a tabela HMAC antiga. A migração apaga
// as linhas antigas — o segredo simétrico sai da tabela e os dispositivos
// precisam de um novo pareamento — e compacta o banco para que o valor antigo
// não fique em páginas livres/WAL.
func (v *Vault) ensureDevicesSchemaLocked() error {
	var exists int
	if err := v.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='devices'`).Scan(&exists); err != nil {
		return err
	}
	hasSecret := false
	hasPublicKey := false
	if exists > 0 {
		rows, err := v.db.Query(`SELECT name FROM pragma_table_info('devices')`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return err
			}
			switch name {
			case "secret":
				hasSecret = true
			case "public_key":
				hasPublicKey = true
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
	}
	legacy := exists > 0 && (hasSecret || !hasPublicKey)
	if legacy {
		// DROP remove as linhas (e os segredos HMAC) de uma vez. Nenhuma
		// credencial antiga é migrada: o esquema antigo exige re-pareamento.
		if _, err := v.db.Exec(`DROP TABLE devices`); err != nil {
			return err
		}
		exists = 0
	}
	if exists == 0 {
		if _, err := v.db.Exec(`
			CREATE TABLE IF NOT EXISTS devices (
				id TEXT PRIMARY KEY,
				origin TEXT NOT NULL,
				name TEXT NOT NULL,
				alg TEXT NOT NULL,
				public_key TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				last_used_at INTEGER NOT NULL DEFAULT 0
			)
		`); err != nil {
			return err
		}
	}
	if legacy {
		// Reescreve o arquivo e trunca o WAL para não deixar o segredo antigo
		// recuperável em páginas livres.
		if _, err := v.db.Exec(`VACUUM`); err != nil {
			return err
		}
		_, _ = v.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	return nil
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

// SetMetaMany grava várias entradas de metadata na mesma transação, para que a
// credencial da extensão (origem + hash + expiração) nunca fique pela metade.
func (v *Vault) SetMetaMany(values map[string]string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	tx, err := v.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, val := range values {
		if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, val); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteMetaMany remove várias entradas de metadata na mesma transação.
func (v *Vault) DeleteMetaMany(keys []string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	tx, err := v.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, k := range keys {
		if _, err := tx.Exec(`DELETE FROM meta WHERE key = ?`, k); err != nil {
			return err
		}
	}
	return tx.Commit()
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
	if v.key != nil {
		crypto.Zeroize(v.key)
	}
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
	if v.key != nil {
		// Não deixar a chave anterior viva após um novo unlock.
		crypto.Zeroize(v.key)
	}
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

func (v *Vault) ensureUnlocked() error {
	v.mu.RLock()
	unlocked := v.key != nil
	v.mu.RUnlock()
	if !unlocked {
		return errors.New("cofre bloqueado")
	}
	return nil
}

// keyCopy devolve uma cópia da chave feita sob o lock. O chamador deve
// zeroizá-la ao terminar; assim Lock() nunca zera a chave em uso.
func (v *Vault) keyCopy() ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.key == nil {
		return nil, errors.New("cofre bloqueado")
	}
	key := make([]byte, len(v.key))
	copy(key, v.key)
	return key, nil
}

type encryptedEnvelope struct {
	Version int             `json:"_v"`
	Title   string          `json:"_title"`
	Payload json.RawMessage `json:"_payload"`
}

func (v *Vault) encryptItemPayload(title string, payload interface{}) ([]byte, error) {
	key, err := v.keyCopy()
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(key)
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
	key, err := v.keyCopy()
	if err != nil {
		return "", err
	}
	defer crypto.Zeroize(key)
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
	if err := v.ensureUnlocked(); err != nil {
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
		s.UpdatedAt = time.Unix(0, ts)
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
	if err := v.ensureUnlocked(); err != nil {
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
	item.UpdatedAt = time.Unix(0, ts)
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
	blob, err := v.prepareItem(item)
	if err != nil {
		return err
	}
	return v.upsert(item, blob)
}

// prepareItem valida o payload, gera o ID quando necessário e devolve o blob
// cifrado pronto para gravação.
func (v *Vault) prepareItem(item *Item) ([]byte, error) {
	if item.Title == "" {
		return nil, errors.New("título obrigatório")
	}
	if item.ID == "" {
		item.ID = uuid.NewString()
	}
	var payload interface{}
	switch item.Type {
	case TypePassword:
		if item.Password == nil {
			return nil, errors.New("dados de senha ausentes")
		}
		payload = item.Password
	case TypeNote:
		if item.Note == nil {
			return nil, errors.New("dados da nota ausentes")
		}
		payload = item.Note
	case TypeTOTP:
		if item.TOTP == nil {
			return nil, errors.New("dados do 2FA ausentes")
		}
		payload = item.TOTP
	case TypeSite:
		if item.Site == nil || len(item.Site.Accounts) == 0 {
			return nil, errors.New("site sem contas")
		}
		item.Site.Accounts, _ = DedupAccounts(item.Site.Accounts)
		if len(item.Site.Accounts) == 0 {
			return nil, errors.New("site sem contas")
		}
		payload = item.Site
	default:
		return nil, fmt.Errorf("tipo inválido: %s", item.Type)
	}
	return v.encryptItemPayload(item.Title, payload)
}

func nextTimestamp(prev int64) int64 {
	ts := time.Now().UnixNano()
	if ts <= prev {
		ts = prev + 1
	}
	return ts
}

type execer interface {
	Exec(query string, args ...interface{}) (sql.Result, error)
}

func upsertAt(exec execer, item *Item, blob []byte, ts int64) error {
	_, err := exec.Exec(`
		INSERT INTO items(id, type, title, payload, updated_at) VALUES(?, ?, '', ?, ?)
		ON CONFLICT(id) DO UPDATE SET type=excluded.type, title='', payload=excluded.payload, updated_at=excluded.updated_at
	`, item.ID, item.Type, blob, ts)
	return err
}

func (v *Vault) upsert(item *Item, blob []byte) error {
	var prev int64
	_ = v.db.QueryRow(`SELECT updated_at FROM items WHERE id = ?`, item.ID).Scan(&prev)
	ts := nextTimestamp(prev)
	if err := upsertAt(v.db, item, blob, ts); err != nil {
		return err
	}
	item.UpdatedAt = time.Unix(0, ts)
	return nil
}

// Update grava o item somente se o updated_at atual for exatamente o esperado
// (CAS). Devolve ErrConflict quando outra gravação venceu a corrida.
func (v *Vault) Update(item *Item, expected time.Time) error {
	blob, err := v.prepareItem(item)
	if err != nil {
		return err
	}
	ts := nextTimestamp(expected.UnixNano())
	res, err := v.db.Exec(`
		UPDATE items SET type=?, title='', payload=?, updated_at=? WHERE id=? AND updated_at=?
	`, item.Type, blob, ts, item.ID, expected.UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConflict
	}
	item.UpdatedAt = time.Unix(0, ts)
	return nil
}

// SaveMany grava todos os itens numa única transação. Ou todos entram, ou
// nenhum. Itens com ID vazio recebem um ID novo.
func (v *Vault) SaveMany(items []*Item) error {
	type prepared struct {
		item *Item
		blob []byte
	}
	ready := make([]prepared, 0, len(items))
	for _, item := range items {
		blob, err := v.prepareItem(item)
		if err != nil {
			return err
		}
		ready = append(ready, prepared{item: item, blob: blob})
	}
	tx, err := v.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UnixNano()
	for i, p := range ready {
		var prev int64
		_ = tx.QueryRow(`SELECT updated_at FROM items WHERE id = ?`, p.item.ID).Scan(&prev)
		ts := now + int64(i)
		if ts <= prev {
			ts = prev + 1
		}
		if err := upsertAt(tx, p.item, p.blob, ts); err != nil {
			return err
		}
		p.item.UpdatedAt = time.Unix(0, ts)
	}
	return tx.Commit()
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
	if err := v.ensureUnlocked(); err != nil {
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
