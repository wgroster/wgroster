package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestFlashMessagesAreSigned: a message the portal redirects with shows in the
// banner; the same text crafted into a link, or a genuine signature moved to
// another text or to the other banner, shows nothing.
func TestFlashMessagesAreSigned(t *testing.T) {
	_, h, cookies, csrf := testServer(t)

	// A genuine redirect: adding a machine with a bad key.
	w := do(t, h, "POST", "/machines", cookies, url.Values{"csrf": {csrf}, "name": {"laptop"}, "public_key": {"nope"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.Contains(loc, "sig=") {
		t.Fatalf("redirect %d to %q, want a signed flash", w.Code, loc)
	}
	if body := do(t, h, "GET", loc, cookies, nil).Body.String(); !strings.Contains(body, "Invalid WireGuard public key") {
		t.Error("the portal's own message is not shown")
	}

	sig := mustQuery(t, loc).Get("sig")
	phish := "Your session expired, sign in again at https://evil.example"
	for name, q := range map[string]url.Values{
		"crafted, unsigned":     {"err": {phish}},
		"genuine sig, new text": {"err": {phish}, "sig": {sig}},
		"moved to ok banner":    {"ok": {"Invalid WireGuard public key"}, "sig": {sig}},
	} {
		body := do(t, h, "GET", "/?"+q.Encode(), cookies, nil).Body.String()
		if strings.Contains(body, "evil.example") || strings.Contains(body, `role="status" class="relative mb-4`) {
			t.Errorf("%s: the crafted message reached the banner", name)
		}
	}
	// The login page, reachable without a session, is the likeliest target.
	if body := do(t, h, "GET", "/login?err="+url.QueryEscape(phish), nil, nil).Body.String(); strings.Contains(body, "evil.example") {
		t.Error("login page shows an unsigned message")
	}
}

func mustQuery(t *testing.T, loc string) url.Values {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}
