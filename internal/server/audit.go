package server

import (
	"net/http"
	"time"
)

// AuditEntry é um registro local, sem segredos (nunca senha, TOTP, token ou nota).
type AuditEntry struct {
	At           time.Time `json:"at"`
	Actor        string    `json:"actor"`
	Action       string    `json:"action"`
	Origin       string    `json:"origin,omitempty"`
	ItemID       string    `json:"itemId,omitempty"`
	AccountIndex int       `json:"accountIndex,omitempty"`
	Detail       string    `json:"detail,omitempty"`
}

const maxAuditEntries = 500

func (s *Server) audit(actor, action, origin, itemID string, accountIndex int, detail string) {
	entry := AuditEntry{
		At:           time.Now().UTC(),
		Actor:        actor,
		Action:       action,
		Origin:       origin,
		ItemID:       itemID,
		AccountIndex: accountIndex,
		Detail:       detail,
	}
	s.auditMu.Lock()
	s.auditEntries = append(s.auditEntries, entry)
	if len(s.auditEntries) > maxAuditEntries {
		s.auditEntries = s.auditEntries[len(s.auditEntries)-maxAuditEntries:]
	}
	s.auditMu.Unlock()
}

func (s *Server) AuditLog() []AuditEntry {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	out := make([]AuditEntry, len(s.auditEntries))
	copy(out, s.auditEntries)
	return out
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !s.requireDashboard(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.AuditLog())
}
