package vault

import (
	"database/sql"
	"errors"
	"time"
)

// ErrDeviceNotFound indica que o dispositivo pareado não existe (nunca existiu
// ou foi revogado/apagado).
var ErrDeviceNotFound = errors.New("dispositivo não encontrado")

// DeviceMaxIdle é o tempo máximo sem uso antes de o dispositivo expirar e
// exigir um novo pareamento. O dashboard mostra a data de expiração; o daemon
// nega auth/operações de dispositivo expirado.
const DeviceMaxIdle = 90 * 24 * time.Hour

// Device é um navegador pareado por código. O servidor guarda apenas a chave
// PÚBLICA do dispositivo (SPKI base64) e o algoritmo; a chave privada fica no
// perfil do Chrome (IndexedDB, não-extraível). Não existe segredo simétrico de
// dispositivo neste banco.
type Device struct {
	ID         string    `json:"id"`
	Origin     string    `json:"origin"`
	Name       string    `json:"name"`
	Alg        string    `json:"alg"`
	PublicKey  string    `json:"-"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Expired    bool      `json:"expired"`
}

// lastActivity é a base da expiração: último uso ou, se nunca usado, criação.
func (d *Device) lastActivity() time.Time {
	if !d.LastUsedAt.IsZero() {
		return d.LastUsedAt
	}
	return d.CreatedAt
}

// refreshExpiry preenche ExpiresAt/Expired a partir do relógio atual.
func (d *Device) refreshExpiry(now time.Time) {
	base := d.lastActivity()
	if base.IsZero() {
		d.ExpiresAt = time.Time{}
		d.Expired = false
		return
	}
	d.ExpiresAt = base.Add(DeviceMaxIdle)
	d.Expired = !now.Before(d.ExpiresAt)
}

// IsExpired informa se o dispositivo passou de DeviceMaxIdle sem uso.
func (d *Device) IsExpired(now time.Time) bool {
	base := d.lastActivity()
	return !base.IsZero() && !now.Before(base.Add(DeviceMaxIdle))
}

// CreateDevice insere um dispositivo ativo. A chave é pública; o servidor não
// conhece (nem aceita) segredo simétrico.
func (v *Vault) CreateDevice(d *Device) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	if d.ID == "" || d.Origin == "" || d.Alg == "" || d.PublicKey == "" {
		return errors.New("dispositivo incompleto")
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	_, err := v.db.Exec(`
		INSERT INTO devices(id, origin, name, alg, public_key, created_at, last_used_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
	`, d.ID, d.Origin, d.Name, d.Alg, d.PublicKey, d.CreatedAt.UnixNano(), d.LastUsedAt.UnixNano())
	return err
}

// GetDevice devolve o dispositivo pelo ID (inclusive expirado; o chamador
// decide negar).
func (v *Vault) GetDevice(id string) (*Device, error) {
	if err := v.EnsureSchema(); err != nil {
		return nil, err
	}
	var d Device
	var created, lastUsed int64
	err := v.db.QueryRow(`SELECT id, origin, name, alg, public_key, created_at, last_used_at FROM devices WHERE id = ?`, id).
		Scan(&d.ID, &d.Origin, &d.Name, &d.Alg, &d.PublicKey, &created, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceNotFound
	}
	if err != nil {
		return nil, err
	}
	d.CreatedAt = time.Unix(0, created)
	if lastUsed > 0 {
		d.LastUsedAt = time.Unix(0, lastUsed)
	}
	d.refreshExpiry(time.Now())
	return &d, nil
}

// ListDevices devolve os dispositivos pareados (inclusive expirados, para o
// dashboard mostrar a data de expiração), mais recentes primeiro.
func (v *Vault) ListDevices() ([]Device, error) {
	if err := v.EnsureSchema(); err != nil {
		return nil, err
	}
	rows, err := v.db.Query(`
		SELECT id, origin, name, alg, created_at, last_used_at
		FROM devices ORDER BY COALESCE(NULLIF(last_used_at, 0), created_at) DESC, created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Device, 0)
	now := time.Now()
	for rows.Next() {
		var d Device
		var created, lastUsed int64
		if err := rows.Scan(&d.ID, &d.Origin, &d.Name, &d.Alg, &created, &lastUsed); err != nil {
			return nil, err
		}
		d.CreatedAt = time.Unix(0, created)
		if lastUsed > 0 {
			d.LastUsedAt = time.Unix(0, lastUsed)
		}
		d.refreshExpiry(now)
		out = append(out, d)
	}
	return out, rows.Err()
}

// TouchDevice atualiza o último uso (auditoria/UX e base da expiração; nunca
// segredo).
func (v *Vault) TouchDevice(id string, at time.Time) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`UPDATE devices SET last_used_at = ? WHERE id = ?`, at.UnixNano(), id)
	return err
}

// RevokeDevice apaga a linha do dispositivo (não só marca): a chave pública
// some do banco e a sessão aberta morre na checagem seguinte.
func (v *Vault) RevokeDevice(id string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	res, err := v.db.Exec(`DELETE FROM devices WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrDeviceNotFound
	}
	return nil
}

// RevokeAllDevices apaga todos os dispositivos (botão "desconectar todos").
func (v *Vault) RevokeAllDevices() error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`DELETE FROM devices`)
	return err
}

// DeleteDevice remove definitivamente (pareamento em voo que perdeu a corrida
// com lock/revogação). Idempotente.
func (v *Vault) DeleteDevice(id string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`DELETE FROM devices WHERE id = ?`, id)
	return err
}
