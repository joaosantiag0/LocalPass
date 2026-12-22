// Package nativehost implementa o protocolo do Native Messaging do Chromium
// (mensagens JSON prefixadas por 4 bytes com o tamanho) e a ponte fina entre a
// extensão e o daemon do LocalPass via unix domain socket.
//
// O processo iniciado pelo Chromium (cmd/localpass-nmh) não interpreta o
// conteúdo das mensagens: apenas repassa frames entre stdin/stdout e o socket.
// Toda a lógica de cofre, pareamento e grants fica no daemon.
package nativehost

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxMessageSize é o teto de um frame em qualquer direção. O Chrome limita a
// 1 MiB mensagens da extensão para o host; usamos um teto próprio maior para
// respostas (listas de metadados) e recusamos frames acima disso.
const MaxMessageSize = 8 << 20 // 8 MiB

var (
	ErrEmptyFrame = errors.New("nativehost: frame vazio")
	ErrFrameLarge = fmt.Errorf("nativehost: frame maior que %d bytes", MaxMessageSize)
)

// Envelope é o formato de mensagem trocado entre extensão, NMH e daemon.
// O NMH não decodifica; o daemon decodifica e responde com o mesmo ID.
type Envelope struct {
	ID    string          `json:"id,omitempty"`
	Type  string          `json:"type"`
	Data  json.RawMessage `json:"data,omitempty"`
	OK    bool            `json:"ok"`
	Error string          `json:"error,omitempty"`
	Code  string          `json:"code,omitempty"`
}

// DecodeEnvelope valida o JSON e exige um type não vazio.
func DecodeEnvelope(payload []byte) (Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(payload, &env); err != nil {
		return Envelope{}, fmt.Errorf("JSON inválido: %w", err)
	}
	if env.Type == "" {
		return Envelope{}, errors.New("mensagem sem type")
	}
	return env, nil
}

// ReadFrame lê um frame length-prefixed do Chrome (little-endian na prática;
// o primeiro corte é macOS + Chrome). Devolve os bytes brutos do JSON.
func ReadFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	size := binary.LittleEndian.Uint32(header[:])
	if size == 0 {
		return nil, ErrEmptyFrame
	}
	if size > MaxMessageSize {
		return nil, ErrFrameLarge
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// WriteFrame escreve um frame length-prefixed. O chamador não deve passar um
// payload vazio nem maior que MaxMessageSize.
func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return ErrEmptyFrame
	}
	if len(payload) > MaxMessageSize {
		return ErrFrameLarge
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// WriteJSON serializa e escreve um Envelope.
func WriteJSON(w io.Writer, env Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return WriteFrame(w, raw)
}
