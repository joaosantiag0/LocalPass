package server

import (
	"encoding/json"
	"net/http"

	"github.com/joaosantiago/localpass/internal/autostart"
)

func (s *Server) handleAutostart(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireDashboard(w, r) {
			return
		}
		info, err := autostart.GetInfo()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, info)
	case http.MethodPost:
		if !s.requireDashboardMutation(w, r) {
			return
		}
		if !s.requireStepUp(w, r) {
			return
		}
		var body struct {
			Enable bool `json:"enable"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "JSON inválido")
			return
		}
		if body.Enable {
			if err := autostart.Install(); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		} else {
			if err := autostart.Uninstall(); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		info, err := autostart.GetInfo()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, info)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}
