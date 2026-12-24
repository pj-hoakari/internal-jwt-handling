package jwtgen

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	internaljwt "github.com/pj-hoakari/internal-jwt-handling"
)

func serve(t *testing.T, mux *http.ServeMux, method, path, body string, response any) int {
	t.Helper()

	recorder := httptest.NewRecorder()
	mux.ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body)))

	if recorder.Code == http.StatusOK {
		if err := json.Unmarshal(recorder.Body.Bytes(), response); err != nil {
			t.Fatalf("%s %s response: %v", method, path, err)
		}
	}

	return recorder.Code
}

func TestServeMuxIssuesTokensThatVerifyAgainstItsJWKS(t *testing.T) {
	mux, err := NewServeMux(Config{
		Issuer:   "service-gateway",
		Audience: "tolo-realtime",
		TokenUse: internaljwt.TokenUseEventAccess,
		Scope:    "events.read",
		TTL:      10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewServeMux: %v", err)
	}

	var jwks internaljwt.JWKS
	if code := serve(t, mux, http.MethodGet, "/.well-known/jwks.json", "", &jwks); code != http.StatusOK {
		t.Fatalf("GET /.well-known/jwks.json = %d", code)
	}

	tests := []struct {
		name         string
		body         string
		wantAudience string
		wantSubject  string
		wantScope    string
		wantTTL      time.Duration
	}{
		{
			"defaults", `{"tenant_id":"0123456789abcdef","event_id":"fedcba9876543210"}`,
			"tolo-realtime", DefaultSubject, "events.read", 10 * time.Minute,
		},
		{
			"overrides", `{"tenant_id":"0123456789abcdef","event_id":"fedcba9876543210","audience":"tolo-guest","subject":"staff-1","scope":"events.manage","ttl":"5m"}`,
			"tolo-guest", "staff-1", "events.manage", 5 * time.Minute,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output Output
			if code := serve(t, mux, http.MethodPost, "/token", tt.body, &output); code != http.StatusOK {
				t.Fatalf("POST /token = %d", code)
			}

			if !reflect.DeepEqual(output.JWKS, jwks) {
				t.Errorf("token JWKS = %v, want the served %v", output.JWKS, jwks)
			}

			claims := verify(t, output, tt.wantAudience)
			if claims.Subject != tt.wantSubject || claims.Scope != tt.wantScope ||
				claims.TenantPublicID != "0123456789abcdef" || claims.EventPublicID != "fedcba9876543210" ||
				claims.TokenUse != internaljwt.TokenUseEventAccess {
				t.Errorf("claims = %+v, want subject %q and scope %q", claims, tt.wantSubject, tt.wantScope)
			}

			if ttl := claims.ExpiresAt.Sub(claims.IssuedAt.Time); ttl != tt.wantTTL {
				t.Errorf("lifetime = %s, want %s", ttl, tt.wantTTL)
			}
		})
	}
}

func TestServeMuxRejectsRequestsItCannotIssueFor(t *testing.T) {
	mux, err := NewServeMux(Config{Issuer: "service-gateway", Audience: "tolo-realtime", TokenUse: internaljwt.TokenUseEventAccess, Scope: "events.read"})
	if err != nil {
		t.Fatalf("NewServeMux: %v", err)
	}

	for name, body := range map[string]string{
		"malformed JSON": `{`,
		"unparsable ttl": `{"tenant_id":"0123456789abcdef","event_id":"fedcba9876543210","ttl":"soon"}`,
		"missing tenant": `{"event_id":"fedcba9876543210"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if code := serve(t, mux, http.MethodPost, "/token", body, nil); code != http.StatusBadRequest {
				t.Errorf("POST /token = %d, want %d", code, http.StatusBadRequest)
			}
		})
	}
}
