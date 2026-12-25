package web

import (
	"strings"
	"testing"
)

// TestSecurityHeadersEverywhere: pages, assets and the agent API all carry the
// isolation headers, and the permissions policy shuts off what the portal
// never uses while leaving the clipboard to the copy buttons.
func TestSecurityHeadersEverywhere(t *testing.T) {
	_, h, cookies, _ := testServer(t)
	for _, path := range []string{"/login", "/", "/static/app.js", "/api/endpoints/1/status", "/healthz"} {
		w := do(t, h, "GET", path, cookies, nil)
		for name, want := range map[string]string{
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
		} {
			if got := w.Header().Get(name); got != want {
				t.Errorf("GET %s: %s = %q, want %q", path, name, got, want)
			}
		}
		pp := w.Header().Get("Permissions-Policy")
		for _, off := range []string{"camera=()", "microphone=()", "geolocation=()", "payment=()"} {
			if !strings.Contains(pp, off) {
				t.Errorf("GET %s: Permissions-Policy %q lacks %s", path, pp, off)
			}
		}
		if strings.Contains(pp, "clipboard") {
			t.Errorf("GET %s: Permissions-Policy %q restricts the clipboard the copy buttons need", path, pp)
		}
	}
}
