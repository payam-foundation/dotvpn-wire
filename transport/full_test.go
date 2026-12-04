// SPDX-License-Identifier: AGPL-3.0-only OR PolyForm-Noncommercial-1.0.0

package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFullStatusRoundTrip(t *testing.T) {
	if got := StatusFromError(ErrFull); got != http.StatusServiceUnavailable {
		t.Fatalf("StatusFromError(ErrFull) = %d", got)
	}
	if !errors.Is(ErrorFromStatus(http.StatusServiceUnavailable), ErrFull) {
		t.Fatal("503 must map to ErrFull")
	}
	if !errors.Is(ErrorFromStatus(http.StatusTooManyRequests), ErrBusy) {
		t.Fatal("429 must stay ErrBusy")
	}
}

type fullBackend struct{}

func (fullBackend) Authenticate(token string) (User, error) {
	if token != "good" {
		return User{}, ErrUnauthorized
	}
	return User{ID: "u"}, nil
}

func (fullBackend) Dial(context.Context, User, string) (net.Conn, error) { return nil, ErrFull }

// A full server answers 503 only to an authenticated caller; everyone else
// still gets the decoy (ADR-015).
func TestFullOnlyAfterAuth(t *testing.T) {
	decoy := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})
	h := ConnectHandler(fullBackend{}, decoy)
	tests := []struct {
		name   string
		auth   string
		method string
		want   int
	}{
		{"no auth header", "", http.MethodConnect, http.StatusTeapot},
		{"plain GET", "Bearer good", http.MethodGet, http.StatusTeapot},
		{"bad token", "Bearer bad", http.MethodConnect, http.StatusProxyAuthRequired},
		{"valid token", "Bearer good", http.MethodConnect, http.StatusServiceUnavailable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://example.com:443", nil)
			r.Host = "example.com:443"
			if tc.auth != "" {
				r.Header.Set("Proxy-Authorization", tc.auth)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("code %d, want %d", w.Code, tc.want)
			}
			if tc.want == http.StatusServiceUnavailable && w.Header().Get("Retry-After") != RetryAfterFull {
				t.Fatalf("missing Retry-After: %v", w.Header())
			}
		})
	}
}
