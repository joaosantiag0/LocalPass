package vault

import (
	"database/sql"
	"errors"
	"time"
)

// ErrDeviceNotFound indica que o dispositivo pareado não existe.
var ErrDeviceNotFound = errors.New("dispositivo não encontrado")

// Device é um navegador pareado por código. O segredo fica no perfil do Chrome
// e neste banco local (não é cifrado pelo cofre porque o desafio HMAC é
// verificado com a chave aberta, antes de qualquer unlock); o que ele protege é
// a identidade do canal nativo, não o conteúdo do cofre.
type Device struct {
	ID         string    `json:"id"`
	Origin     string    `json:"origin"`
	Name       string    `json:"name"`
	Secret     string    `json:"-"`
	CreatedAt  time.Time `json:"createdAt"`
	LastUsedAt time.Time `json:"lastUsedAt"`
	Revoked    bool      `json:"revoked"`
}

// CreateDevice insere um dispositivo ativo.
func (v *Vault) CreateDevice(d *Device) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	if d.ID == "" || d.Origin == "" || d.Secret == "" {
		return errors.New("dispositivo incompleto")
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now()
	}
	_, err := v.db.Exec(`
		INSERT INTO devices(id, origin, name, secret, created_at, last_used_at, revoked)
		VALUES(?, ?, ?, ?, ?, ?, 0)
	`, d.ID, d.Origin, d.Name, d.Secret, d.CreatedAt.UnixNano(), d.LastUsedAt.UnixNano())
	return err
}

// GetDevice devolve o dispositivo pelo ID, inclusive revogado (o chamador
// decide negar).
func (v *Vault) GetDevice(id string) (*Device, error) {
	if err := v.EnsureSchema(); err != nil {
		return nil, err
	}
	var d Device
	var created, lastUsed int64
	var revoked int
	err := v.db.QueryRow(`SELECT id, origin, name, secret, created_at, last_used_at, revoked FROM devices WHERE id = ?`, id).
		Scan(&d.ID, &d.Origin, &d.Name, &d.Secret, &created, &lastUsed, &revoked)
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
	d.Revoked = revoked != 0
	return &d, nil
}

// ListDevices devolve os dispositivos ativos, mais recentes primeiro.
func (v *Vault) ListDevices() ([]Device, error) {
	if err := v.EnsureSchema(); err != nil {
		return nil, err
	}
	rows, err := v.db.Query(`
		SELECT id, origin, name, created_at, last_used_at
		FROM devices WHERE revoked = 0 ORDER BY last_used_at DESC, created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Device, 0)
	for rows.Next() {
		var d Device
		var created, lastUsed int64
		if err := rows.Scan(&d.ID, &d.Origin, &d.Name, &created, &lastUsed); err != nil {
			return nil, err
		}
		d.CreatedAt = time.Unix(0, created)
		if lastUsed > 0 {
			d.LastUsedAt = time.Unix(0, lastUsed)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// TouchDevice atualiza o último uso (auditoria/UX; nunca segredo).
func (v *Vault) TouchDevice(id string, at time.Time) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`UPDATE devices SET last_used_at = ? WHERE id = ? AND revoked = 0`, at.UnixNano(), id)
	return err
}

// RevokeDevice revoga um dispositivo específico sem tocar nos outros.
func (v *Vault) RevokeDevice(id string, at time.Time) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	res, err := v.db.Exec(`UPDATE devices SET revoked = 1, last_used_at = ? WHERE id = ?`, at.UnixNano(), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrDeviceNotFound
	}
	return nil
}

// RevokeAllDevices revoga todos os dispositivos ativos (botão "desconectar
// todos").
func (v *Vault) RevokeAllDevices(at time.Time) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`UPDATE devices SET revoked = 1, last_used_at = ? WHERE revoked = 0`, at.UnixNano())
	return err
}

// DeleteDevice remove definitivamente (usado quando um pareamento em voo perde
// a corrida com lock/revogação).
func (v *Vault) DeleteDevice(id string) error {
	if err := v.EnsureSchema(); err != nil {
		return err
	}
	_, err := v.db.Exec(`DELETE FROM devices WHERE id = ?`, id)
	return err
}
