package jwtgen

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"
)

type tokenRequest struct {
	Audience       string `json:"audience"`
	TokenUse       string `json:"token_use"`
	TenantPublicID string `json:"tenant_id"`
	EventPublicID  string `json:"event_id"`
	Subject        string `json:"subject"`
	Scope          string `json:"scope"`
	TTL            string `json:"ttl"`
}

func NewServeMux(defaults Config) (*http.ServeMux, error) {
	generator, err := NewGenerator(defaults.KeyID)
	if err != nil {
		return nil, err
	}

	jwks, err := generator.JWKS()
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jwks)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		config, err := decodeTokenRequest(r.Body, defaults)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)

			return
		}

		output, err := generator.generate(r.Context(), config)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)

			return
		}

		writeJSON(w, output)
	})

	return mux, nil
}

func decodeTokenRequest(body io.Reader, defaults Config) (Config, error) {
	req := tokenRequest{
		Audience:       defaults.Audience,
		TokenUse:       defaults.TokenUse,
		TenantPublicID: defaults.TenantPublicID,
		EventPublicID:  defaults.EventPublicID,
		Subject:        defaults.Subject,
		Scope:          defaults.Scope,
		TTL:            defaults.TTL.String(),
	}
	if err := json.NewDecoder(body).Decode(&req); err != nil {
		return Config{}, err
	}

	ttl, err := time.ParseDuration(req.TTL)
	if err != nil {
		return Config{}, err
	}

	config := defaults
	config.Audience = req.Audience
	config.TokenUse = req.TokenUse
	config.TenantPublicID = req.TenantPublicID
	config.EventPublicID = req.EventPublicID
	config.Subject = req.Subject
	config.Scope = req.Scope
	config.TTL = ttl

	return config, nil
}

func writeJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")

	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write response failed", "error", err)
	}
}
