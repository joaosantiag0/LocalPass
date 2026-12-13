package server

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/joaosantiago/localpass/internal/vault"
)

// O código de pareamento é gerado no dashboard (com step-up) e consumido pelo
// daemon quando a extensão o envia pelo Native Messaging host.
func (s *Server) issuePairCode() (string, time.Time) {
	code := randomPairCode()
	s.extMu.Lock()
	s.pairCode = code
	s.pairCodeExpires = time.Now().Add(pairCodeTTL)
	s.pairAttempts = 0
	exp := s.pairCodeExpires
	s.extMu.Unlock()
	return code, exp
}

// consumePairCode compara e consome o código na mesma seção crítica. Duas
// conexões nativas com o mesmo código não pareiam duas vezes.
func (s *Server) consumePairCode(code string) bool {
	s.extMu.Lock()
	defer s.extMu.Unlock()
	now := time.Now()
	valid := s.pairCode != "" && !now.After(s.pairCodeExpires) &&
		s.pairAttempts < maxPairAttempts &&
		secureEqual(strings.TrimSpace(code), s.pairCode)
	if !valid {
		s.pairAttempts++
		if s.pairAttempts >= maxPairAttempts {
			s.pairCode = ""
			s.pairCodeExpires = time.Time{}
		}
		return false
	}
	s.pairCode = ""
	s.pairCodeExpires = time.Time{}
	s.pairAttempts = 0
	return true
}

func sanitizeDeviceName(name string) string {
	name = strings.TrimSpace(name)
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)
	if clean == "" {
		clean = "Chrome"
	}
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

func (s *Server) handleDevicePairCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireDashboardMutation(w, r) {
		return
	}
	if !s.requireStepUp(w, r) {
		return
	}
	code, exp := s.issuePairCode()
	s.audit("dashboard", "device.pair_code", r.Header.Get("Origin"), "", 0, "")
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"code":      code,
		"expiresAt": exp.UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireDashboard(w, r) {
		return
	}
	devices, err := s.vault.ListDevices()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "não foi possível listar os dispositivos")
		return
	}
	// Device.PublicKey tem json:"-" e nunca é serializado; o dashboard recebe
	// nome, algoritmo, datas de criação/último uso e expiração.
	writeJSON(w, http.StatusOK, devices)
}

func (s *Server) handleDeviceByID(w http.ResponseWriter, r *http.Request) {
	if !s.requireDashboardMutation(w, r) {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/devices/")
	if rest == "revoke-all" {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		if err := s.vault.RevokeAllDevices(); err != nil {
			writeErr(w, http.StatusInternalServerError, "não foi possível revogar os dispositivos; tente novamente")
			return
		}
		s.clearEphemeralState()
		s.audit("dashboard", "device.revoke_all", r.Header.Get("Origin"), "", 0, "")
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
		return
	}

	id := strings.TrimSuffix(rest, "/revoke")
	if id == "" || strings.Contains(id, "/") {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.vault.RevokeDevice(id); err != nil {
		if errors.Is(err, vault.ErrDeviceNotFound) {
			writeErr(w, http.StatusNotFound, "dispositivo não encontrado")
			return
		}
		writeErr(w, http.StatusInternalServerError, "não foi possível revogar o dispositivo; tente novamente")
		return
	}
	// Revogar um dispositivo invalida grants e sessões em voo de forma
	// linearizável; os outros dispositivos continuam pareados e reautenticam
	// com o próprio segredo.
	s.invalidateGrantsAndGen()
	s.clearPairCode()
	s.audit("dashboard", "device.revoke", r.Header.Get("Origin"), "", 0, "id="+id)
	log.Printf("localpass: dispositivo %s revogado", id)
	writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
}
