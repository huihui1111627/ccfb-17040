// Package web serves the disklab dashboard: a single self-contained page that
// shows per-host gap composition, per-process deleted-but-open handles, reclaim
// suggestions with predicted vs actual release, and fill forecasts.
package web

import (
	"embed"
	"encoding/json"
	"net/http"

	"disklab/internal/fleet"
)

//go:embed static/*
var staticFS embed.FS

// Server wraps the fleet and HTTP routes.
type Server struct {
	fleet *fleet.Fleet
	mux   *http.ServeMux
}

// New builds a server over an already-populated fleet.
func New(fl *fleet.Fleet) *Server {
	s := &Server{fleet: fl, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/hosts", s.handleHosts)
	s.mux.HandleFunc("GET /api/hosts/{name}", s.handleHost)
	s.mux.Handle("GET /", http.FileServer(http.FS(staticFS)))
}

// ListenAndServe starts the HTTP server.
func (s *Server) ListenAndServe(addr string) error {
	return http.ListenAndServe(addr, s.mux)
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.fleet.Hosts())
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	v, ok := s.fleet.Host(name)
	if !ok {
		http.Error(w, "host not found", http.StatusNotFound)
		return
	}
	writeJSON(w, v)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
