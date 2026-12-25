package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/wgroster/wgroster/internal/config"
	"github.com/wgroster/wgroster/internal/ipam"
	"github.com/wgroster/wgroster/internal/ldap"
	"github.com/wgroster/wgroster/internal/store"
	"golang.org/x/crypto/bcrypt"
)

func key(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// testServer builds a Server backed by a temp SQLite DB and an admin session.
func testServer(t *testing.T) (*Server, http.Handler, []*http.Cookie, string) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	cfg := &config.Config{SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"}, BaseURL: "http://x"}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	sess, err := srv.sess.Issue(rec, "admin", "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.Handler(), rec.Result().Cookies(), sess.CSRF
}

func do(t *testing.T, h http.Handler, method, path string, cookies []*http.Cookie, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	var body *strings.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	} else {
		body = strings.NewReader("")
	}
	r := httptest.NewRequest(method, path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestEndToEndFlow(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	epKey := key(2)
	mKey := key(1)

	// 1. Admin creates an endpoint.
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {epKey},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
		"persistent_keepalive": {"25"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	if len(eps) != 1 {
		t.Fatalf("expected 1 endpoint, got %d", len(eps))
	}
	ep := eps[0]

	// 2. User adds a machine.
	w = do(t, h, "POST", "/machines", cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "public_key": {mKey},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("add machine: got %d", w.Code)
	}
	machines, _ := srv.store.ListMachines()
	if len(machines) != 1 || machines[0].Status != store.StatusPending {
		t.Fatalf("expected 1 pending machine, got %+v", machines)
	}
	mID := machines[0].ID

	// 3. Admin approves it (edit modal: name, public key, address, endpoint).
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "public_key": {mKey},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("approve: got %d (%s)", w.Code, w.Body)
	}

	// 4. User downloads the config.
	w = do(t, h, "GET", fmt.Sprintf("/machines/%d/config?download=1", mID), cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("config download: got %d", w.Code)
	}
	for _, want := range []string{"Address = 10.0.0.5/32", "Endpoint = vpn-par:51820", "AllowedIPs = 192.168.1.0/24"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("config missing %q", want)
		}
	}

	// 5. An out-of-range address is rejected.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "public_key": {mKey},
		"address": {"192.0.2.1"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("expected out-of-range address rejection, got %d %q", w.Code, w.Header().Get("Location"))
	}

	// 6. Concentrator uploads a status dump (bearer token).
	dump := fmt.Sprintf("%s\t(none)\t203.0.113.5:1234\t10.0.0.5/32\t%d\t1024\t2048\t25", mKey, time.Now().Unix())
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/endpoints/%d/status", ep.ID), strings.NewReader(dump))
	r.Header.Set("Authorization", "Bearer "+ep.UploadToken)
	sw := httptest.NewRecorder()
	h.ServeHTTP(sw, r)
	if sw.Code != http.StatusNoContent {
		t.Fatalf("status upload: got %d (%s)", sw.Code, sw.Body)
	}

	// 7. Status table shows the peer as online.
	w = do(t, h, "GET", "/admin/status/table", cookies, nil)
	if !strings.Contains(w.Body.String(), "online") || !strings.Contains(w.Body.String(), "laptop") {
		t.Errorf("status table missing online laptop:\n%s", w.Body)
	}

	// 8. Expected-peers (wg format) lists the machine for provisioning.
	r = httptest.NewRequest("GET", fmt.Sprintf("/api/endpoints/%d/expected-peers?format=wg", ep.ID), nil)
	r.Header.Set("Authorization", "Bearer "+ep.UploadToken)
	pw := httptest.NewRecorder()
	h.ServeHTTP(pw, r)
	if !strings.Contains(pw.Body.String(), mKey) || !strings.Contains(pw.Body.String(), "AllowedIPs = 10.0.0.5/32") {
		t.Errorf("expected-peers missing entry:\n%s", pw.Body)
	}

	// 8b. The concentrator can pull its own full wg0.conf with the same token.
	r = httptest.NewRequest("GET", fmt.Sprintf("/api/endpoints/%d/config", ep.ID), nil)
	r.Header.Set("Authorization", "Bearer "+ep.UploadToken)
	cw := httptest.NewRecorder()
	h.ServeHTTP(cw, r)
	for _, want := range []string{"[Interface]", "<CONCENTRATOR_PRIVATE_KEY>", "[Peer]", mKey, "AllowedIPs = 10.0.0.5/32"} {
		if !strings.Contains(cw.Body.String(), want) {
			t.Errorf("endpoint config missing %q:\n%s", want, cw.Body)
		}
	}

	// 9. A wrong token is rejected. The response is 404 (identical to an unknown
	// endpoint id) so endpoint ids cannot be enumerated by status code.
	r = httptest.NewRequest("GET", fmt.Sprintf("/api/endpoints/%d/expected-peers", ep.ID), nil)
	r.Header.Set("Authorization", "Bearer wrong")
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, r)
	if bw.Code != http.StatusNotFound {
		t.Errorf("bad token: got %d, want 404", bw.Code)
	}
}

func TestLocalAdminLogin(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		la   config.LocalAdmin
		pass string
		ok   bool
	}{
		{"bcrypt ok", config.LocalAdmin{Username: "admin", PasswordHash: string(hash)}, "s3cret", true},
		{"bcrypt wrong", config.LocalAdmin{Username: "admin", PasswordHash: string(hash)}, "nope", false},
		{"plain ok", config.LocalAdmin{Username: "admin", Password: "p4ss"}, "p4ss", true},
		{"plain wrong", config.LocalAdmin{Username: "admin", Password: "p4ss"}, "x", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, _ := store.Open(t.TempDir() + "/test.db")
			defer st.Close()
			cfg := &config.Config{SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"}, LocalAdmin: c.la}
			pool, _ := ipam.New(cfg.VPNCIDR...)
			srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
			if err != nil {
				t.Fatal(err)
			}
			h := srv.Handler()

			w := do(t, h, "POST", "/login", nil, url.Values{"uid": {"admin"}, "password": {c.pass}})
			loc := w.Header().Get("Location")
			gotSession := len(w.Result().Cookies()) > 0

			if c.ok {
				if loc != "/" || !gotSession {
					t.Fatalf("expected successful login, got location=%q session=%v", loc, gotSession)
				}
				// The minted session must grant admin access.
				w2 := do(t, h, "GET", "/admin/endpoints", w.Result().Cookies(), nil)
				if w2.Code != http.StatusOK {
					t.Errorf("admin page: got %d, want 200", w2.Code)
				}
			} else {
				if !strings.Contains(loc, "err=") || gotSession {
					t.Fatalf("expected rejected login, got location=%q session=%v", loc, gotSession)
				}
			}
		})
	}
}

func TestRegenerateToken(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: %d", w.Code)
	}
	eps, _ := srv.store.ListEndpoints()
	ep := eps[0]
	old := ep.UploadToken

	w = do(t, h, "POST", fmt.Sprintf("/admin/endpoints/%d/regenerate-token", ep.ID), cookies, url.Values{"csrf": {csrf}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("regenerate: %d", w.Code)
	}
	eps, _ = srv.store.ListEndpoints()
	if eps[0].UploadToken == old || eps[0].UploadToken == "" {
		t.Fatalf("token was not regenerated (%q -> %q)", old, eps[0].UploadToken)
	}

	// The old token must no longer authenticate (404: indistinguishable from an
	// unknown endpoint id, to prevent enumeration).
	r := httptest.NewRequest("GET", fmt.Sprintf("/api/endpoints/%d/expected-peers", ep.ID), nil)
	r.Header.Set("Authorization", "Bearer "+old)
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	if rw.Code != http.StatusNotFound {
		t.Errorf("old token still works: got %d, want 404", rw.Code)
	}
}

func TestMetricsAndSecurityHeaders(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})

	// Security headers are present on a normal response, and the CSP is strict
	// (assets are self-hosted, so no unsafe-inline/unsafe-eval).
	w := do(t, h, "GET", "/login", nil, nil)
	csp := w.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Error("missing Content-Security-Policy header")
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("CSP is not strict: %q", csp)
	}

	// Embedded assets are served.
	for _, asset := range []string{"/static/app.css", "/static/app.js", "/static/htmx.min.js", "/static/qrcode-generator.js"} {
		a := do(t, h, "GET", asset, nil, nil)
		if a.Code != http.StatusOK {
			t.Errorf("asset %s: got %d, want 200", asset, a.Code)
		}
	}
	// HSTS only when cookie_secure; testServer leaves it false.
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Error("unexpected HSTS header without cookie_secure")
	}

	// /metrics requires auth: anonymous is rejected, an admin session is allowed.
	if anon := do(t, h, "GET", "/metrics", nil, nil); anon.Code != http.StatusUnauthorized {
		t.Errorf("anonymous /metrics: got %d, want 401", anon.Code)
	}
	m := do(t, h, "GET", "/metrics", cookies, nil)
	if m.Code != http.StatusOK {
		t.Fatalf("/metrics with admin session: got %d", m.Code)
	}
	for _, want := range []string{"wg_endpoints_total 1", `wg_peers_online{endpoint="paris"}`, "wg_machines_total"} {
		if !strings.Contains(m.Body.String(), want) {
			t.Errorf("/metrics missing %q\n%s", want, m.Body)
		}
	}
	_ = srv
}

func TestMetricsTokenProtection(t *testing.T) {
	st, _ := store.Open(t.TempDir() + "/test.db")
	defer st.Close()
	cfg := &config.Config{SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"}, MetricsToken: "s3cret"}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	r := httptest.NewRequest("GET", "/metrics", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("no token: got %d, want 401", w.Code)
	}

	r = httptest.NewRequest("GET", "/metrics", nil)
	r.Header.Set("Authorization", "Bearer s3cret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("with token: got %d, want 200", w.Code)
	}
}

func TestAdminCreateAndEditMachine(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	ep := mustEndpoint(t, srv)

	// Admin creates a machine, active immediately (no pending step).
	w := do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create: got %d (%s)", w.Code, w.Body)
	}
	machines, _ := srv.store.ListMachines()
	if len(machines) != 1 {
		t.Fatalf("expected 1 machine, got %d", len(machines))
	}
	m := machines[0]
	if m.Status != store.StatusActive || m.Address != "10.0.0.5" || m.OwnerUID != "alice" {
		t.Fatalf("unexpected machine: %+v", m)
	}

	// Edit name and public key.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d", m.ID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop-pro"}, "public_key": {key(3)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("edit: got %d (%s)", w.Code, w.Body)
	}
	got, _ := srv.store.GetMachine(m.ID)
	if got.Name != "laptop-pro" || got.PublicKey != key(3) {
		t.Errorf("edit not applied: name=%q key=%q", got.Name, got.PublicKey)
	}
}

func mustEndpoint(t *testing.T, srv *Server) *store.Endpoint {
	t.Helper()
	eps, err := srv.store.ListEndpoints()
	if err != nil || len(eps) == 0 {
		t.Fatalf("no endpoint: %v", err)
	}
	return eps[0]
}

func TestChangePassword(t *testing.T) {
	hash, _ := bcrypt.GenerateFromPassword([]byte("s3cret"), bcrypt.MinCost)
	st, _ := store.Open(t.TempDir() + "/test.db")
	defer st.Close()
	cfg := &config.Config{
		SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"},
		LocalAdmin: config.LocalAdmin{Username: "admin", PasswordHash: string(hash)},
	}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	rec := httptest.NewRecorder()
	sess, _ := srv.sess.Issue(rec, "admin", "", true, true)
	cookies := rec.Result().Cookies()

	// Wrong current password is rejected.
	w := do(t, h, "POST", "/account/password", cookies, url.Values{
		"csrf": {sess.CSRF}, "current_password": {"wrong"}, "new_password": {"newpassw0rd"}, "confirm_password": {"newpassw0rd"},
	})
	if !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("expected rejection of wrong current password, got %q", w.Header().Get("Location"))
	}

	// Successful change.
	w = do(t, h, "POST", "/account/password", cookies, url.Values{
		"csrf": {sess.CSRF}, "current_password": {"s3cret"}, "new_password": {"newpassw0rd"}, "confirm_password": {"newpassw0rd"},
	})
	if !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("change failed: %q", w.Header().Get("Location"))
	}

	// New password now logs in; the old one no longer works.
	if lw := do(t, h, "POST", "/login", nil, url.Values{"uid": {"admin"}, "password": {"newpassw0rd"}}); lw.Header().Get("Location") != "/" {
		t.Errorf("new password login failed: %q", lw.Header().Get("Location"))
	}
	if lw := do(t, h, "POST", "/login", nil, url.Values{"uid": {"admin"}, "password": {"s3cret"}}); !strings.Contains(lw.Header().Get("Location"), "err=") {
		t.Errorf("old password should be rejected, got %q", lw.Header().Get("Location"))
	}
}

func TestAlertsWebhook(t *testing.T) {
	ch := make(chan alertPayload, 4)
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p alertPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode webhook payload: %v", err)
		}
		ch <- p
	}))
	defer ws.Close()

	st, _ := store.Open(t.TempDir() + "/test.db")
	defer st.Close()
	cfg := &config.Config{SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"}, AlertWebhookURL: ws.URL}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}

	// Endpoint with an active machine but no report → "missing" drift.
	ep := &store.Endpoint{Name: "par", PublicKey: "k", HostPort: "h:1", UploadToken: "t"}
	if err := st.CreateEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	m := &store.Machine{OwnerUID: "alice", Name: "laptop", PublicKey: "pk"}
	if err := st.CreateMachine(m); err != nil {
		t.Fatal(err)
	}
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{ep.ID}, "admin"); err != nil {
		t.Fatal(err)
	}

	firing := map[alertKey]string{}
	srv.evalAlerts(context.Background(), firing)

	select {
	case p := <-ch:
		if p.Type != "missing" || p.Status != "firing" || p.Endpoint != "par" {
			t.Errorf("unexpected alert payload: %+v", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no webhook call received")
	}

	// Second evaluation with the same state must not re-fire.
	srv.evalAlerts(context.Background(), firing)
	select {
	case p := <-ch:
		t.Errorf("unexpected re-fire: %+v", p)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestUserEditOwnMachine(t *testing.T) {
	srv, h, _, _ := testServer(t)
	rec := httptest.NewRecorder()
	bob, _ := srv.sess.Issue(rec, "bob", "", false, false) // non-admin
	bobCookies := rec.Result().Cookies()

	bm := &store.Machine{OwnerUID: "bob", Name: "laptop", PublicKey: key(1)}
	if err := srv.store.CreateMachine(bm); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.ApproveMachine(bm.ID, "10.0.0.5", nil, "admin"); err != nil {
		t.Fatal(err)
	}
	am := &store.Machine{OwnerUID: "alice", Name: "alaptop", PublicKey: key(2)}
	if err := srv.store.CreateMachine(am); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.ApproveMachine(am.ID, "10.0.0.6", nil, "admin"); err != nil {
		t.Fatal(err)
	}

	// Rename only — stays active; address/endpoints in the form are ignored.
	w := do(t, h, "POST", fmt.Sprintf("/machines/%d", bm.ID), bobCookies, url.Values{
		"csrf": {bob.CSRF}, "name": {"laptop2"}, "public_key": {key(1)},
		"address": {"10.0.0.99"}, "endpoint_ids": {"999"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("rename: got %d", w.Code)
	}
	got, _ := srv.store.GetMachine(bm.ID)
	if got.Name != "laptop2" || got.Status != store.StatusActive || got.Address != "10.0.0.5" {
		t.Fatalf("after rename: %+v (address must stay 10.0.0.5, still active)", got)
	}

	// Change the public key — goes back to pending, address kept.
	w = do(t, h, "POST", fmt.Sprintf("/machines/%d", bm.ID), bobCookies, url.Values{
		"csrf": {bob.CSRF}, "name": {"laptop2"}, "public_key": {key(3)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("key change: got %d", w.Code)
	}
	got, _ = srv.store.GetMachine(bm.ID)
	if got.PublicKey != key(3) || got.Status != store.StatusPending || got.Address != "10.0.0.5" {
		t.Fatalf("after key change: %+v (want pending, key3, address kept)", got)
	}

	// Bob cannot edit Alice's machine.
	w = do(t, h, "POST", fmt.Sprintf("/machines/%d", am.ID), bobCookies, url.Values{
		"csrf": {bob.CSRF}, "name": {"hijack"}, "public_key": {key(4)},
	})
	if w.Code != http.StatusForbidden {
		t.Errorf("editing another user's machine: got %d, want 403", w.Code)
	}
}

func TestSelfEnroll(t *testing.T) {
	st, _ := store.Open(t.TempDir() + "/test.db")
	defer st.Close()
	cfg := &config.Config{
		SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"},
		SelfEnroll: true, SelfEnrollEndpoint: "paris", MaxPendingPerUser: 1,
	}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	ep := &store.Endpoint{Name: "paris", PublicKey: key(2), HostPort: "vpn:51820", AllowedIPs: "10.0.0.0/8", UploadToken: "t"}
	if err := st.CreateEndpoint(ep); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	sess, _ := srv.sess.Issue(rec, "bob", "", false, false)
	cookies := rec.Result().Cookies()

	w := do(t, h, "POST", "/machines/enroll", cookies, url.Values{
		"csrf": {sess.CSRF}, "name": {"phone"}, "public_key": {key(1)},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("enroll: got %d (%s)", w.Code, w.Body)
	}
	var resp enrollResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Address != "10.0.0.1/32" || resp.Peer.Endpoint != "vpn:51820" || resp.Peer.PublicKey != key(2) {
		t.Fatalf("unexpected enroll response: %+v", resp)
	}

	machines, _ := st.ListMachines()
	if len(machines) != 1 || machines[0].Status != store.StatusPending || machines[0].Address != "10.0.0.1" || machines[0].OwnerUID != "bob" {
		t.Fatalf("unexpected machine: %+v", machines)
	}
	ids, _ := st.EndpointIDsForMachine(machines[0].ID)
	if len(ids) != 1 || ids[0] != ep.ID {
		t.Errorf("endpoint not linked: %v", ids)
	}

	// Per-user cap reached → next enrollment is rejected.
	w2 := do(t, h, "POST", "/machines/enroll", cookies, url.Values{
		"csrf": {sess.CSRF}, "name": {"phone2"}, "public_key": {key(3)},
	})
	if w2.Code != http.StatusTooManyRequests {
		t.Errorf("cap: got %d, want 429", w2.Code)
	}
}

func TestSelfEnrollDisabled(t *testing.T) {
	_, h, cookies, csrf := testServer(t) // testServer has self_enroll off
	w := do(t, h, "POST", "/machines/enroll", cookies, url.Values{
		"csrf": {csrf}, "name": {"phone"}, "public_key": {key(1)},
	})
	if w.Code != http.StatusForbidden {
		t.Errorf("disabled enroll: got %d, want 403", w.Code)
	}
}

func TestCSRFRequired(t *testing.T) {
	_, h, cookies, _ := testServer(t)
	// POST without csrf token must be rejected.
	w := do(t, h, "POST", "/machines", cookies, url.Values{"name": {"x"}, "public_key": {key(1)}})
	if w.Code != http.StatusForbidden {
		t.Errorf("missing CSRF: got %d, want 403", w.Code)
	}
}

func TestAvatar(t *testing.T) {
	srv, h, cookies, _ := testServer(t) // admin session, uid "admin"

	// No cached photo yet → 404 (template falls back to the initial badge).
	if w := do(t, h, "GET", "/avatar/admin", cookies, nil); w.Code != http.StatusNotFound {
		t.Fatalf("avatar without photo: got %d, want 404", w.Code)
	}

	// Cache a photo for the admin, then the navbar avatar is served with its type.
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4}
	if err := srv.store.UpsertUserProfile("admin", "Admin User", png, "image/png"); err != nil {
		t.Fatal(err)
	}
	w := do(t, h, "GET", "/avatar/admin", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("avatar: got %d, want 200", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("content-type = %q, want image/png", ct)
	}
	if !bytes.Equal(w.Body.Bytes(), png) {
		t.Errorf("avatar body mismatch")
	}

	// A cached photo makes the navbar render an <img> instead of the initial.
	if d := do(t, h, "GET", "/", cookies, nil); !strings.Contains(d.Body.String(), `src="/avatar/admin"`) {
		t.Errorf("dashboard navbar missing avatar img:\n%s", d.Body)
	}

	// Fetching another user's avatar is 404 for a non-admin; admin may fetch any
	// (here it is simply absent → 404).
	if w := do(t, h, "GET", "/avatar/someoneelse", cookies, nil); w.Code != http.StatusNotFound {
		t.Errorf("absent other-user avatar: got %d, want 404", w.Code)
	}
}

// uploadDump posts a "wg show dump" body the way an endpoint's agent would.
func uploadDump(t *testing.T, h http.Handler, ep *store.Endpoint, dump string) {
	t.Helper()
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/endpoints/%d/status", ep.ID), strings.NewReader(dump))
	r.Header.Set("Authorization", "Bearer "+ep.UploadToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("status upload: got %d (%s)", w.Code, w.Body)
	}
}

// dumpLine renders one peer line of a wg dump with a fresh handshake.
func dumpLine(pubKey, allowedIPs string) string {
	return fmt.Sprintf("%s\t(none)\t203.0.113.9:1234\t%s\t%d\t10\t20\t25", pubKey, allowedIPs, time.Now().Unix())
}

func endpointByName(t *testing.T, srv *Server, name string) *store.Endpoint {
	t.Helper()
	eps, err := srv.store.ListEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range eps {
		if e.Name == name {
			return e
		}
	}
	t.Fatalf("no endpoint named %q", name)
	return nil
}

func statusFor(t *testing.T, srv *Server, name string) endpointStatus {
	t.Helper()
	statuses, err := srv.buildStatus()
	if err != nil {
		t.Fatal(err)
	}
	for _, es := range statuses {
		if es.E.Name == name {
			return es
		}
	}
	t.Fatalf("no status for endpoint %q", name)
	return endpointStatus{}
}

// TestAdoptUnexpectedPeer covers importing a config that predates the portal: a
// hub reports a public key nobody declared, and the drawer turns it into a
// machine in one step.
func TestAdoptUnexpectedPeer(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	ep := mustEndpoint(t, srv)

	unknown := key(9)
	uploadDump(t, h, ep, dumpLine(unknown, "10.0.0.42/32"))

	if es := statusFor(t, srv, "paris"); es.Extra != 1 || es.Unlinked != 0 {
		t.Fatalf("want 1 extra / 0 unlinked, got %d/%d", es.Extra, es.Unlinked)
	}

	// The drawer offers the adopt form, prefilled with the address the hub
	// already announces (so the concentrator needs no change).
	w := do(t, h, "GET", fmt.Sprintf("/admin/peer?endpoint=%d&key=%s", ep.ID, url.QueryEscape(unknown)), cookies, nil)
	for _, want := range []string{"/admin/peers/adopt", `value="10.0.0.42"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("drawer missing %q:\n%s", want, w.Body)
		}
	}

	w = do(t, h, "POST", "/admin/peers/adopt", cookies, url.Values{
		"csrf": {csrf}, "endpoint": {fmt.Sprint(ep.ID)}, "key": {unknown},
		"owner_uid": {"alice"}, "name": {"legacy-laptop"}, "address": {"10.0.0.42"},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("adopt: got %d %q (%s)", w.Code, w.Header().Get("Location"), w.Body)
	}
	m, err := srv.store.MachineByPublicKey(unknown)
	if err != nil {
		t.Fatalf("adopted machine not found: %v", err)
	}
	if m.Status != store.StatusActive || m.Address != "10.0.0.42" || m.OwnerUID != "alice" || m.Name != "legacy-laptop" {
		t.Fatalf("adopted machine: %+v", m)
	}
	if ids, _ := srv.store.EndpointIDsForMachine(m.ID); len(ids) != 1 || ids[0] != ep.ID {
		t.Errorf("endpoint links: %v, want [%d]", ids, ep.ID)
	}

	// The drift is resolved: the peer is now expected, and online.
	if es := statusFor(t, srv, "paris"); es.Extra != 0 || es.OnlineN != 1 {
		t.Errorf("after adopt: extra=%d online=%d, want 0/1", es.Extra, es.OnlineN)
	}

	// Adopting again is refused rather than creating a duplicate.
	w = do(t, h, "POST", "/admin/peers/adopt", cookies, url.Values{
		"csrf": {csrf}, "endpoint": {fmt.Sprint(ep.ID)}, "key": {unknown},
		"owner_uid": {"bob"}, "name": {"dup"}, "address": {"10.0.0.43"},
	})
	if !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("re-adopt should be rejected, got %q", w.Header().Get("Location"))
	}

	// A key the hub never reported cannot be adopted (the routes act only on
	// peers actually present in a report).
	w = do(t, h, "POST", "/admin/peers/adopt", cookies, url.Values{
		"csrf": {csrf}, "endpoint": {fmt.Sprint(ep.ID)}, "key": {key(7)},
		"owner_uid": {"bob"}, "name": {"ghost"}, "address": {"10.0.0.44"},
	})
	if w.Code != http.StatusNotFound {
		t.Errorf("adopt of an unreported key: got %d, want 404", w.Code)
	}
}

// TestLinkUnlinkedPeer covers the other half of the drift: the hub carries a key
// the portal knows, but the machine is not active on that endpoint.
func TestLinkUnlinkedPeer(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	// Two sites a machine can legitimately use at once: their AllowedIPs are
	// disjoint, so each route belongs to exactly one tunnel.
	for i, ep := range []struct{ name, allowed string }{
		{"paris", "192.168.1.0/24"},
		{"lyon", "192.168.2.0/24"},
	} {
		do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
			"csrf": {csrf}, "name": {ep.name}, "public_key": {key(byte(20 + i))},
			"host_port": {"vpn:51820"}, "allowed_ips": {ep.allowed},
		})
	}
	paris, lyon := endpointByName(t, srv, "paris"), endpointByName(t, srv, "lyon")

	// An active machine on paris only, which lyon's hub also carries.
	mKey := key(1)
	do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {mKey},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(paris.ID)},
	})
	uploadDump(t, h, lyon, dumpLine(mKey, "10.0.0.5/32"))

	es := statusFor(t, srv, "lyon")
	if es.Unlinked != 1 || es.Extra != 0 {
		t.Fatalf("lyon: want 1 unlinked / 0 extra, got %d/%d", es.Unlinked, es.Extra)
	}
	if es.Peers[0].State != statePeerUnlinked || es.Peers[0].Pending {
		t.Fatalf("peer state: %q pending=%v", es.Peers[0].State, es.Peers[0].Pending)
	}

	// The drawer offers to link, keeping the address already assigned.
	w := do(t, h, "GET", fmt.Sprintf("/admin/peer?endpoint=%d&key=%s", lyon.ID, url.QueryEscape(mKey)), cookies, nil)
	for _, want := range []string{"/admin/peers/link", `value="10.0.0.5"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("drawer missing %q:\n%s", want, w.Body)
		}
	}

	w = do(t, h, "POST", "/admin/peers/link", cookies, url.Values{
		"csrf": {csrf}, "endpoint": {fmt.Sprint(lyon.ID)}, "key": {mKey}, "address": {"10.0.0.5"},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("link: got %d %q (%s)", w.Code, w.Header().Get("Location"), w.Body)
	}
	m, _ := srv.store.MachineByPublicKey(mKey)
	ids, _ := srv.store.EndpointIDsForMachine(m.ID)
	if len(ids) != 2 || m.Address != "10.0.0.5" {
		t.Errorf("after link: address=%q endpoints=%v, want 10.0.0.5 on both", m.Address, ids)
	}
	if es := statusFor(t, srv, "lyon"); es.Unlinked != 0 || es.OnlineN != 1 {
		t.Errorf("lyon after link: unlinked=%d online=%d, want 0/1", es.Unlinked, es.OnlineN)
	}

	// Same route approves a machine still pending, which the hub already carries.
	pKey := key(4)
	do(t, h, "POST", "/machines", cookies, url.Values{"csrf": {csrf}, "name": {"phone"}, "public_key": {pKey}})
	uploadDump(t, h, paris, dumpLine(pKey, "10.0.0.6/32"))
	es = statusFor(t, srv, "paris")
	var pending *peerStatus
	for i := range es.Peers {
		if es.Peers[i].PublicKey == pKey {
			pending = &es.Peers[i]
		}
	}
	if pending == nil || pending.State != statePeerUnlinked || !pending.Pending {
		t.Fatalf("pending peer not reported as unlinked+pending: %+v", pending)
	}
	w = do(t, h, "POST", "/admin/peers/link", cookies, url.Values{
		"csrf": {csrf}, "endpoint": {fmt.Sprint(paris.ID)}, "key": {pKey}, "address": {"10.0.0.6"},
	})
	if !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("approve via link: %q (%s)", w.Header().Get("Location"), w.Body)
	}
	pm, _ := srv.store.MachineByPublicKey(pKey)
	if pm.Status != store.StatusActive || pm.Address != "10.0.0.6" {
		t.Errorf("approved machine: %+v", pm)
	}
}

func TestAuditLimit(t *testing.T) {
	cases := []struct {
		raw  string
		want int
	}{
		{"", 300},
		{"300", 300},
		{"1000", 1000},
		{"5000", 5000},
		{"99999", 300}, // not offered: fall back rather than scan the whole table
		{"0", 300},
		{"-1", 300},
		{"abc", 300},
	}
	for _, tc := range cases {
		if got := auditLimit(tc.raw); got != tc.want {
			t.Errorf("auditLimit(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestAuditPage(t *testing.T) {
	_, h, cookies, csrf := testServer(t)
	// Any admin action records an audit entry.
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})

	w := do(t, h, "GET", "/admin/audit", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /admin/audit: got %d", w.Code)
	}
	body := w.Body.String()
	// The filter box and per-row haystack drive the client-side search.
	for _, want := range []string{`id="a-search"`, `class="a-item`, "data-haystack=", "paris"} {
		if !strings.Contains(body, want) {
			t.Errorf("audit page missing %q", want)
		}
	}
	// Every offered limit is selectable.
	for _, l := range auditLimits {
		if !strings.Contains(body, fmt.Sprintf(`<option value="%d"`, l)) {
			t.Errorf("audit page missing the limit-%d option", l)
		}
	}

	// A rejected limit still renders the page (falling back to the default).
	if w := do(t, h, "GET", "/admin/audit?limit=99999", cookies, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/audit?limit=99999: got %d", w.Code)
	}

	// The page and its export are admin-only.
	srv2, h2, _, _ := testServer(t)
	rec := httptest.NewRecorder()
	bob, _ := srv2.sess.Issue(rec, "bob", "", false, false)
	_ = bob
	for _, path := range []string{"/admin/audit", "/admin/audit.csv"} {
		if w := do(t, h2, "GET", path, rec.Result().Cookies(), nil); w.Code == http.StatusOK {
			t.Errorf("a non-admin session reached %s", path)
		}
	}
}

func TestAuditFiltersAndCSVExport(t *testing.T) {
	srv, h, cookies, _ := testServer(t)
	for _, e := range [][3]string{
		{"admin", "endpoint.create", "paris"},
		{"system", "machine.dormant", "bob/phone"},
		{"admin", "machine.approve", "=HYPERLINK(\"http://evil\")"},
	} {
		if err := srv.store.AddAudit(e[0], e[1], e[2]); err != nil {
			t.Fatal(err)
		}
	}

	// Filters run server-side and are echoed back into the form; the export
	// link carries them (but not the page size).
	w := do(t, h, "GET", "/admin/audit?actor=system&q=PHONE&limit=1000&from=bogus", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET filtered audit: %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "bob/phone") || strings.Contains(body, ">paris<") {
		t.Errorf("filtered page lists the wrong entries:\n%s", body)
	}
	for _, want := range []string{
		`value="PHONE"`, `<option value="system" selected>`, `<option value="1000" selected>`,
		`href="/admin/audit.csv?actor=system&amp;q=PHONE"`, `hover:underline">Reset</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("filtered page missing %s", want)
		}
	}
	if strings.Contains(body, "bogus") {
		t.Error("an invalid date was echoed back")
	}

	// A filter matching nothing keeps the form, with a message.
	w = do(t, h, "GET", "/admin/audit?q=nothing-matches", cookies, nil)
	if body := w.Body.String(); !strings.Contains(body, "No entry matches these filters") || !strings.Contains(body, `name="actor"`) {
		t.Errorf("empty result page:\n%s", body)
	}

	// The CSV export applies the same filters.
	w = do(t, h, "GET", "/admin/audit.csv?actor=admin", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET audit.csv: %d", w.Code)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("Content-Type = %q", ct)
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="wgroster-audit-`) {
		t.Errorf("Content-Disposition = %q", cd)
	}
	records, err := csv.NewReader(w.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || strings.Join(records[0], ",") != "id,time,actor,action,target" {
		t.Fatalf("csv = %q, want a header and the 2 admin entries", records)
	}
	// Newest first, and a formula-looking target is defused.
	if records[1][3] != "machine.approve" || records[1][4] != `'=HYPERLINK("http://evil")` {
		t.Errorf("first row = %q", records[1])
	}
	if records[2][4] != "paris" {
		t.Errorf("second row = %q", records[2])
	}
}

func TestParseAuditFilterDates(t *testing.T) {
	f, form := parseAuditFilter(url.Values{"from": {"2026-03-01"}, "to": {"2026-03-02"}})
	if want := time.Date(2026, 3, 1, 0, 0, 0, 0, time.Local); !f.Since.Equal(want) {
		t.Errorf("Since = %v, want %v", f.Since, want)
	}
	// "to" is inclusive: the filter ends at the start of the next day.
	if want := time.Date(2026, 3, 3, 0, 0, 0, 0, time.Local); !f.Until.Equal(want) {
		t.Errorf("Until = %v, want %v", f.Until, want)
	}
	if form.From != "2026-03-01" || form.To != "2026-03-02" {
		t.Errorf("form = %+v", form)
	}

	long := strings.Repeat("é", auditQueryMax)
	if f, _ := parseAuditFilter(url.Values{"q": {long}}); len(f.Query) > auditQueryMax || !utf8.ValidString(f.Query) {
		t.Errorf("long query not capped to valid UTF-8: %d bytes", len(f.Query))
	}
}

func TestMetricsBuildInfoAndLabelEscaping(t *testing.T) {
	_, h, cookies, csrf := testServer(t)
	// A quote in the endpoint name must be escaped exactly once.
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {`pa"ris`}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})

	w := do(t, h, "GET", "/metrics", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics: got %d", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, `wg_build_info{version="dev"} 1`) {
		t.Errorf("/metrics missing wg_build_info\n%s", body)
	}
	if !strings.Contains(body, `wg_peers_online{endpoint="pa\"ris"}`) {
		t.Errorf("endpoint label is not escaped as Prometheus expects\n%s", body)
	}
	if strings.Contains(body, `\\"`) {
		t.Errorf("endpoint label is double-escaped\n%s", body)
	}
}
func TestCSPRestrictsFormAction(t *testing.T) {
	_, h, _, _ := testServer(t)
	csp := do(t, h, "GET", "/login", nil, nil).Header().Get("Content-Security-Policy")
	// default-src does not cover form-action, so it must be spelled out: the login
	// form posts a password and every mutating form posts a CSRF token.
	if !strings.Contains(csp, "form-action 'self'") {
		t.Errorf("CSP is missing form-action 'self': %q", csp)
	}
}

// The fleet status is the most expensive read in the portal and has three
// concurrent consumers, so it is cached for a few seconds.
func TestStatusCache(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})

	first, err := srv.status()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 1 {
		t.Fatalf("got %d endpoints, want 1", len(first))
	}

	// A second endpoint appears, but the cached status is served as is.
	if err := srv.store.CreateEndpoint(&store.Endpoint{
		Name: "ams", PublicKey: key(3), HostPort: "ams:51820", UploadToken: "t",
	}); err != nil {
		t.Fatal(err)
	}
	cached, err := srv.status()
	if err != nil {
		t.Fatal(err)
	}
	if len(cached) != 1 {
		t.Errorf("got %d endpoints, want the cached 1", len(cached))
	}

	// Once the entry ages past the TTL it is rebuilt.
	srv.statusMu.Lock()
	srv.statusCachedAt = time.Now().Add(-statusCacheTTL - time.Second)
	srv.statusMu.Unlock()
	fresh, err := srv.status()
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 2 {
		t.Errorf("got %d endpoints after the TTL, want 2", len(fresh))
	}
}

// The dashboard poll must fetch only the machine list, and that fragment must be
// the same markup the page embeds — with a usable CSRF token, since the fragment
// carries the delete/edit forms but has no page envelope.
func TestDashboardListFragment(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"admin"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {"1"},
	})

	frag := do(t, h, "GET", "/machines/list", cookies, nil)
	if frag.Code != http.StatusOK {
		t.Fatalf("GET /machines/list: got %d", frag.Code)
	}
	body := frag.Body.String()
	// A fragment, not a page: no layout, but the polling wrapper must come back or
	// the swap would drop the refresh timer.
	if strings.Contains(body, "<!doctype") || strings.Contains(body, "<nav") {
		t.Error("fragment includes the page layout")
	}
	for _, want := range []string{`id="dash-list"`, "data-poll", `hx-get="/machines/list"`, "laptop", csrf} {
		if !strings.Contains(body, want) {
			t.Errorf("fragment missing %q", want)
		}
	}

	// The page embeds the identical list, so the two never drift apart.
	page := do(t, h, "GET", "/", cookies, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET /: got %d", page.Code)
	}
	if !strings.Contains(page.Body.String(), strings.TrimSpace(body)) {
		t.Error("the page does not embed the same list markup as the fragment")
	}

	// It is per-user: another session must not see this machine.
	rec := httptest.NewRecorder()
	if _, err := srv.sess.Issue(rec, "bob", "", false, false); err != nil {
		t.Fatal(err)
	}
	other := do(t, h, "GET", "/machines/list", rec.Result().Cookies(), nil)
	if other.Code != http.StatusOK {
		t.Fatalf("bob's fragment: got %d", other.Code)
	}
	if strings.Contains(other.Body.String(), "laptop") {
		t.Error("the fragment leaked another user's machine")
	}
	// Anonymous access is refused like the page itself.
	if anon := do(t, h, "GET", "/machines/list", nil, nil); anon.Code == http.StatusOK {
		t.Error("the fragment is reachable without a session")
	}
}

// TestAdminMachineConfig covers the admin route to any machine's config: the
// machines list offers it per row, the page renders for a machine the admin does
// not own (without the private-key helpers, which only make sense on the device)
// and the download still hands out the template.
func TestAdminMachineConfig(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	ep := eps[0]

	// The session is "admin"; this machine belongs to bob.
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"bob"}, "name": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: got %d (%s)", w.Code, w.Header().Get("Location"))
	}
	machines, _ := srv.store.ListMachines()
	if len(machines) != 1 {
		t.Fatalf("expected 1 machine, got %d", len(machines))
	}
	mID := machines[0].ID

	list := do(t, h, "GET", "/admin/machines", cookies, nil)
	if list.Code != http.StatusOK {
		t.Fatalf("machines page: got %d", list.Code)
	}
	if want := fmt.Sprintf(`href="/machines/%d/config"`, mID); !strings.Contains(list.Body.String(), want) {
		t.Errorf("machines page has no config link (%s)", want)
	}
	page := do(t, h, "GET", fmt.Sprintf("/machines/%d/config", mID), cookies, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("config page for another owner: got %d", page.Code)
	}
	body := page.Body.String()
	for _, want := range []string{"owned by bob", "Address = 10.0.0.5/32", "Download with placeholder"} {
		if !strings.Contains(body, want) {
			t.Errorf("config page missing %q", want)
		}
	}
	if strings.Contains(body, `id="privkey"`) {
		t.Error("the private-key/QR helpers must be hidden on someone else's machine")
	}
	if strings.Contains(body, "data-os-tabs") {
		t.Error("install instructions are for the owner, not shown on someone else's machine")
	}

	dl := do(t, h, "GET", fmt.Sprintf("/machines/%d/config?download=1", mID), cookies, nil)
	if dl.Code != http.StatusOK {
		t.Fatalf("config download: got %d", dl.Code)
	}
	if cd := dl.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="laptop.conf"`) {
		t.Errorf("unexpected Content-Disposition %q", cd)
	}
	if !strings.Contains(dl.Body.String(), "PrivateKey = <YOUR_PRIVATE_KEY>") {
		t.Errorf("downloaded config should keep the private-key placeholder:\n%s", dl.Body.String())
	}

	// A non-admin still cannot reach someone else's machine.
	rec := httptest.NewRecorder()
	if _, err := srv.sess.Issue(rec, "carol", "", false, false); err != nil {
		t.Fatal(err)
	}
	if other := do(t, h, "GET", fmt.Sprintf("/machines/%d/config", mID), rec.Result().Cookies(), nil); other.Code != http.StatusForbidden {
		t.Errorf("non-admin access: got %d, want 403", other.Code)
	}
}

// TestAdminMachinesListDisinherits guards the peer drawer against htmx attribute
// inheritance. The machine list refreshes itself with hx-select/hx-swap, and
// htmx passes both down to every descendant — including the per-row buttons that
// load the drawer. Inherited, hx-select="#m-list" matches nothing in the drawer
// fragment and hx-swap="outerHTML" then replaces the drawer body with nothing,
// so clicking "Status" opened an empty white panel.
func TestAdminMachinesListDisinherits(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"bob"}, "name": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(eps[0].ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: got %d (%s)", w.Code, w.Header().Get("Location"))
	}

	page := do(t, h, "GET", "/admin/machines", cookies, nil)
	if page.Code != http.StatusOK {
		t.Fatalf("machines page: got %d", page.Code)
	}
	body := page.Body.String()
	// The row button that loads the drawer must exist, or this test proves nothing.
	if !strings.Contains(body, `hx-target="#peer-drawer-body"`) {
		t.Fatal("no peer-drawer button on the machines page")
	}
	list := body[strings.Index(body, `id="m-list"`):]
	if !strings.Contains(list[:strings.Index(list, ">")], `hx-disinherit="*"`) {
		t.Error(`#m-list must carry hx-disinherit="*" so its swap attributes do not reach the drawer buttons`)
	}
}

// TestMachineIconRoundTrip drives the icon through the handlers that write it:
// the admin create form, the admin edit form and a user editing their own
// machine. Anything outside the known set falls back to the default rather than
// being refused.
func TestMachineIconRoundTrip(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	epID := fmt.Sprint(eps[0].ID)

	// The session is "admin", so this machine is also editable as its owner.
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"admin"}, "name": {"laptop"}, "icon": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {epID},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: got %d (%s)", w.Code, w.Header().Get("Location"))
	}
	machines, _ := srv.store.ListMachines()
	if len(machines) != 1 {
		t.Fatalf("expected 1 machine, got %d", len(machines))
	}
	mID := machines[0].ID
	if machines[0].Icon != "laptop" {
		t.Errorf("created icon %q, want laptop", machines[0].Icon)
	}

	icon := func() string {
		t.Helper()
		m, err := srv.store.GetMachine(mID)
		if err != nil {
			t.Fatal(err)
		}
		return m.Icon
	}

	// Admin edit switches it, and the picker comes back preselected.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "icon": {"server"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {epID},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("admin edit: got %d (%s)", w.Code, w.Header().Get("Location"))
	}
	if got := icon(); got != "server" {
		t.Errorf("after admin edit: icon %q, want server", got)
	}
	page := do(t, h, "GET", "/admin/machines", cookies, nil)
	if want := `value="server" class="sr-only" checked`; !strings.Contains(page.Body.String(), want) {
		t.Errorf("the admin picker does not preselect the current icon (%s)", want)
	}

	// The owner can change it from their own dashboard, without re-approval:
	// only a key change sends a machine back to pending.
	w = do(t, h, "POST", fmt.Sprintf("/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "icon": {"phone"}, "public_key": {key(1)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("user edit: got %d (%s)", w.Code, w.Header().Get("Location"))
	}
	if got := icon(); got != "phone" {
		t.Errorf("after user edit: icon %q, want phone", got)
	}
	if m, _ := srv.store.GetMachine(mID); m.Status != store.StatusActive {
		t.Errorf("changing the icon must not send the machine back to %q", m.Status)
	}

	// A value outside the set is normalized, not rejected.
	w = do(t, h, "POST", fmt.Sprintf("/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "icon": {"nas"}, "public_key": {key(1)},
	})
	if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "err=") {
		t.Fatalf("unknown icon should be accepted: got %d %q", w.Code, w.Header().Get("Location"))
	}
	if got := icon(); got != store.DefaultMachineIcon {
		t.Errorf("unknown icon stored as %q, want %q", got, store.DefaultMachineIcon)
	}

	// The dashboard fragment renders standalone and embeds the picker, so it
	// must resolve there too (it is parsed without the surrounding page).
	frag := do(t, h, "GET", "/machines/list", cookies, nil)
	if frag.Code != http.StatusOK {
		t.Fatalf("dashboard fragment: got %d", frag.Code)
	}
	if !strings.Contains(frag.Body.String(), `name="icon"`) {
		t.Error("the dashboard fragment has no icon picker")
	}
}

// TestStatusTableShowsMachineIcons: the fleet status table names machines, so it
// carries their icon too — but a reported key no machine claims has none, and
// must not fall back to a device that does not exist in the portal.
func TestStatusTableShowsMachineIcons(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	ep := eps[0]
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"bob"}, "name": {"laptop"}, "icon": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: got %d (%s)", w.Code, w.Header().Get("Location"))
	}

	// The hub reports the known machine plus a key the portal never saw.
	stranger := key(9)
	dump := fmt.Sprintf("%s\t(none)\t51820\toff\n%s\t(none)\t198.51.100.4:51820\t10.0.0.5/32\t%d\t100\t200\toff\n"+
		"%s\t(none)\t198.51.100.9:51820\t10.0.0.200/32\t%d\t10\t20\toff\n",
		key(2), key(1), time.Now().Unix(), stranger, time.Now().Unix())
	r := httptest.NewRequest("POST", fmt.Sprintf("/api/endpoints/%d/status", ep.ID), strings.NewReader(dump))
	r.Header.Set("Authorization", "Bearer "+ep.UploadToken)
	up := httptest.NewRecorder()
	h.ServeHTTP(up, r)
	if up.Code != http.StatusNoContent && up.Code != http.StatusOK {
		t.Fatalf("status upload: got %d (%s)", up.Code, up.Body)
	}

	table := do(t, h, "GET", "/admin/status/table", cookies, nil)
	if table.Code != http.StatusOK {
		t.Fatalf("status table: got %d", table.Code)
	}
	body := table.Body.String()
	if !strings.Contains(body, string(machineIcon("laptop", 14))) {
		t.Error("the status table does not show the machine's icon")
	}
	// The unknown peer has no machine, so no icon: the only drawings on the page
	// are the known machine's and the endpoint sparkline.
	if n := strings.Count(body, `viewBox="0 0 24 24"`); n != 1 {
		t.Errorf("expected exactly 1 device icon in the table, got %d", n)
	}
}

// A disabled machine is out of service but not forgotten: it leaves every
// concentrator's expected peer list while keeping its address and endpoint
// links, stays out of the review queue, and its config is no longer served.
func TestDisableAndEnableMachine(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	ep := eps[0]

	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: got %d (%s)", w.Code, w.Body)
	}
	machines, _ := srv.store.ListMachines()
	mID := machines[0].ID

	// Disable it.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d/disable", mID), cookies, url.Values{"csrf": {csrf}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("disable: got %d (%s)", w.Code, w.Body)
	}
	m, err := srv.store.GetMachine(mID)
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != store.StatusDisabled {
		t.Fatalf("status = %q, want %q", m.Status, store.StatusDisabled)
	}
	if m.Address != "10.0.0.5" {
		t.Errorf("address = %q, want it kept", m.Address)
	}
	if peers, err := srv.store.ActiveMachinesForEndpoint(ep.ID); err != nil || len(peers) != 0 {
		t.Errorf("expected peers = %d, err %v, want 0", len(peers), err)
	}
	if n, err := srv.store.CountPendingByOwner("alice"); err != nil || n != 0 {
		t.Errorf("pending count = %d, err %v, want 0", n, err)
	}

	// The concentrator's own config no longer carries it either.
	w = do(t, h, "GET", fmt.Sprintf("/admin/endpoints/%d/config", ep.ID), cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("endpoint config: got %d", w.Code)
	}
	if strings.Contains(w.Body.String(), key(1)) {
		t.Error("disabled machine still present in the concentrator config")
	}

	// Its owner cannot pull a config any more.
	w = do(t, h, "GET", fmt.Sprintf("/machines/%d/config", mID), cookies, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "disabled") {
		t.Errorf("config while disabled: got %d %q", w.Code, w.Header().Get("Location"))
	}

	// Editing it does not quietly put it back into service.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop2"}, "public_key": {key(1)},
		"address": {"10.0.0.6"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("edit while disabled: got %d (%s)", w.Code, w.Body)
	}
	m, _ = srv.store.GetMachine(mID)
	if m.Status != store.StatusDisabled {
		t.Errorf("edit re-activated a disabled machine: status = %q", m.Status)
	}
	if m.Address != "10.0.0.6" {
		t.Errorf("address = %q, want the edit applied", m.Address)
	}

	// Enable it again.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d/enable", mID), cookies, url.Values{"csrf": {csrf}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("enable: got %d (%s)", w.Code, w.Body)
	}
	m, _ = srv.store.GetMachine(mID)
	if m.Status != store.StatusActive {
		t.Fatalf("status after enable = %q, want %q", m.Status, store.StatusActive)
	}
	if peers, err := srv.store.ActiveMachinesForEndpoint(ep.ID); err != nil || len(peers) != 1 {
		t.Errorf("expected peers after enable = %d, err %v, want 1", len(peers), err)
	}
}

// Enabling only applies to a disabled machine — a pending one goes through
// review, where an address and endpoints are assigned.
func TestEnableRejectsPendingMachine(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/machines", cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "public_key": {key(1)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("add machine: got %d", w.Code)
	}
	machines, _ := srv.store.ListMachines()
	mID := machines[0].ID

	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d/enable", mID), cookies, url.Values{"csrf": {csrf}})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("enable a pending machine: got %d %q, want an error redirect", w.Code, w.Header().Get("Location"))
	}
	m, _ := srv.store.GetMachine(mID)
	if m.Status != store.StatusPending {
		t.Errorf("status = %q, want it untouched", m.Status)
	}
}

// The portal never talks to a concentrator, so a malformed endpoint field is
// only ever discovered by the client that refuses the generated config. Catch it
// at the form instead.
func TestEndpointFieldValidation(t *testing.T) {
	_, h, cookies, csrf := testServer(t)
	base := func() url.Values {
		return url.Values{
			"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
		}
	}
	tests := []struct {
		name  string
		field string
		value string
		want  string
	}{
		{"allowed IPs typo", "allowed_ips", "192.168.1.0/24, 10.0.0.0/8x", "allowed+IPs"},
		{"allowed IPs range", "allowed_ips", "10.0.0.0-10.0.0.255", "allowed+IPs"},
		{"prefix too long", "allowed_ips", "10.0.0.0/33", "allowed+IPs"},
		{"host without port", "host_port", "vpn.example.com", "host%3Aport"},
		{"port out of range", "host_port", "vpn.example.com:99999", "valid+port"},
		{"dns typo", "dns", "1.1.1.1, 300.1.1.1 ", "DNS"},
		{"tunnel ip typo", "tunnel_ip", "10.0.0.256", "tunnel+IP"},
		{"mtu out of range", "mtu", "42", "MTU"},
		{"keepalive out of range", "persistent_keepalive", "99999", "keepalive"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			form := base()
			form.Set(tc.field, tc.value)
			w := do(t, h, "POST", "/admin/endpoints", cookies, form)
			loc := w.Header().Get("Location")
			if w.Code != http.StatusSeeOther || !strings.Contains(loc, "err=") {
				t.Fatalf("got %d %q, want an error redirect", w.Code, loc)
			}
			if !strings.Contains(loc, tc.want) {
				t.Errorf("error = %q, want it to mention %q", loc, tc.want)
			}
		})
	}

	// A valid endpoint still goes through, including IPv6 and a search domain.
	form := base()
	form.Set("name", "lyon")
	form.Set("allowed_ips", "192.168.1.0/24, fd00::/8, 10.0.0.5")
	form.Set("dns", "1.1.1.1, corp.example.com")
	form.Set("mtu", "1420")
	form.Set("persistent_keepalive", "25")
	w := do(t, h, "POST", "/admin/endpoints", cookies, form)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Errorf("valid endpoint refused: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// A machine gets one [Peer] per endpoint in a single config, and WireGuard
// routes each allowed IP to exactly one of them: overlapping endpoints cannot be
// combined, whichever end the overlap is introduced from.
func TestOverlappingEndpointsCannotBeCombined(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	mk := func(name, allowed string, k byte) *store.Endpoint {
		t.Helper()
		w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
			"csrf": {csrf}, "name": {name}, "public_key": {key(k)},
			"host_port": {"vpn:51820"}, "allowed_ips": {allowed},
		})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("create %s: %d (%s)", name, w.Code, w.Body)
		}
		return endpointByName(t, srv, name)
	}
	paris := mk("paris", "192.168.1.0/24", 20)
	lyon := mk("lyon", "192.168.2.0/24", 21)
	everything := mk("everything", "", 22) // empty means 0.0.0.0/0

	// Disjoint sites: fine.
	w := do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(paris.ID), fmt.Sprint(lyon.ID)},
	})
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Fatalf("disjoint endpoints refused: %d %q", w.Code, w.Header().Get("Location"))
	}

	// One of them routing everything: refused, and the message names both.
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"bob"}, "name": {"laptop"}, "public_key": {key(2)},
		"address": {"10.0.0.6"}, "endpoint_ids": {fmt.Sprint(paris.ID), fmt.Sprint(everything.ID)},
	})
	loc := w.Header().Get("Location")
	if !strings.Contains(loc, "err=") || !strings.Contains(loc, "paris") || !strings.Contains(loc, "everything") {
		t.Errorf("overlapping endpoints accepted or badly reported: %q", loc)
	}
	if machines, _ := srv.store.ListMachines(); len(machines) != 1 {
		t.Errorf("machine created despite the conflict: %d machines", len(machines))
	}

	// The same conflict introduced from the endpoint side is refused too: lyon is
	// already combined with paris, so it cannot grow to cover paris's network.
	w = do(t, h, "POST", fmt.Sprintf("/admin/endpoints/%d", lyon.ID), cookies, url.Values{
		"csrf": {csrf}, "name": {"lyon"}, "public_key": {key(21)},
		"host_port": {"vpn:51820"}, "allowed_ips": {"192.168.0.0/16"},
	})
	loc = w.Header().Get("Location")
	if !strings.Contains(loc, "err=") || !strings.Contains(loc, "alice") {
		t.Errorf("widening an endpoint into a conflict was accepted: %q", loc)
	}
	if got := endpointByName(t, srv, "lyon"); got.AllowedIPs != "192.168.2.0/24" {
		t.Errorf("allowed IPs = %q, want the edit rejected", got.AllowedIPs)
	}

	// Narrowing it elsewhere is still allowed.
	w = do(t, h, "POST", fmt.Sprintf("/admin/endpoints/%d", lyon.ID), cookies, url.Values{
		"csrf": {csrf}, "name": {"lyon"}, "public_key": {key(21)},
		"host_port": {"vpn:51820"}, "allowed_ips": {"192.168.2.0/25"},
	})
	if !strings.Contains(w.Header().Get("Location"), "ok=") {
		t.Errorf("a harmless endpoint edit was refused: %q", w.Header().Get("Location"))
	}
}

// The machines list shows where each peer connects from: it is how an
// administrator recognises a device that moved or a tunnel coming up from an
// unexpected network. A peer the hub carries but that never handshaked reads
// "never", not the Unix epoch.
func TestAdminMachinesShowsRemoteOrigin(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: %d (%s)", w.Code, w.Body)
	}
	ep := endpointByName(t, srv, "paris")

	seen, never := key(1), key(3)
	for i, k := range []string{seen, never} {
		w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
			"csrf": {csrf}, "owner_uid": {"alice"}, "name": {fmt.Sprintf("m%d", i)}, "public_key": {k},
			"address": {fmt.Sprintf("10.0.0.%d", i+1)}, "endpoint_ids": {fmt.Sprint(ep.ID)},
		})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("create machine: %d (%s)", w.Code, w.Body)
		}
	}
	if err := srv.store.ReplaceStatus(ep.ID, []store.StatusPeer{
		{PublicKey: seen, LastHandshake: time.Now().Add(-time.Minute), RemoteEndpoint: "203.0.113.9:41234"},
		{PublicKey: never}, // carried by the hub, never handshaked
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	w = do(t, h, "GET", "/admin/machines", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("machines page: %d", w.Code)
	}
	body := w.Body.String()
	// Visible text: the address alone. The ephemeral source port changes on
	// every NAT rebind, so it belongs in the tooltip, not on the row.
	if !strings.Contains(body, ">203.0.113.9</span>") {
		t.Error("the remote address is not shown on the row")
	}
	if !strings.Contains(body, `title="203.0.113.9:41234"`) {
		t.Error("the tooltip should spell out the full host:port")
	}
	if !strings.Contains(body, "last handshake never") {
		t.Error("a peer that never handshaked should read \"never\"")
	}
}

// The machines page polls its list, not itself: the fragment must render the
// same rows without the page envelope around them.
func TestAdminMachinesListFragment(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: %d", w.Code)
	}
	ep := endpointByName(t, srv, "paris")
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: %d (%s)", w.Code, w.Body)
	}

	w = do(t, h, "GET", "/admin/machines/list", cookies, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list fragment: %d", w.Code)
	}
	body := w.Body.String()
	for _, want := range []string{`id="m-list"`, "laptop", "10.0.0.5"} {
		if !strings.Contains(body, want) {
			t.Errorf("fragment missing %q", want)
		}
	}
	// A fragment, not a page: no layout, and no second copy of the create form.
	for _, unwanted := range []string{"<!doctype html>", `action="/admin/machines"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("fragment should not contain %q", unwanted)
		}
	}
	// The CSRF token must survive into the fragment, or its forms 403.
	if !strings.Contains(body, csrf) {
		t.Error("fragment carries no CSRF token")
	}

	// The public key is abbreviated on the row and copied in full from it.
	k := key(1)
	if !strings.Contains(body, ">"+k[:12]+"…</button>") {
		t.Error("the public key is not abbreviated on the row")
	}
	if !strings.Contains(body, `data-copy-text="`+k+`"`) {
		t.Error("the row does not offer the full key to copy")
	}
}

// Owners waiting on an administrator come first, and a row can be found by
// what an administrator actually knows about it: an address, a key.
func TestAdminMachinesOrderingAndSearchFields(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(9)}, "host_port": {"vpn:51820"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: %d", w.Code)
	}
	ep := endpointByName(t, srv, "paris")

	// alice sorts first but is settled; zoe has a machine awaiting review.
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: %d (%s)", w.Code, w.Body)
	}
	m := &store.Machine{OwnerUID: "zoe", Name: "phone", PublicKey: key(2)}
	if err := srv.store.CreateMachine(m); err != nil {
		t.Fatal(err)
	}

	body := do(t, h, "GET", "/admin/machines/list", cookies, nil).Body.String()
	if strings.Index(body, ">zoe<") > strings.Index(body, ">alice<") {
		t.Error("the owner with a machine awaiting review should come first")
	}
	// The row carries what people search by.
	for _, want := range []string{"10.0.0.5", strings.ToLower(key(1))} {
		if !strings.Contains(body, want) {
			t.Errorf("search haystack missing %q", want)
		}
	}
	if !strings.Contains(body, `data-dormant="0"`) {
		t.Error("rows carry no dormancy marker for the filter to read")
	}
}

// A peer's live status is per endpoint, so a machine on two sites gets one
// button per site instead of a single one silently pointing at the first.
func TestAdminMachinesStatusButtonPerEndpoint(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	for i, ep := range []struct{ name, allowed string }{
		{"paris", "192.168.1.0/24"},
		{"lyon", "192.168.2.0/24"},
	} {
		w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
			"csrf": {csrf}, "name": {ep.name}, "public_key": {key(byte(20 + i))},
			"host_port": {"vpn:51820"}, "allowed_ips": {ep.allowed},
		})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("create %s: %d (%s)", ep.name, w.Code, w.Body)
		}
	}
	paris, lyon := endpointByName(t, srv, "paris"), endpointByName(t, srv, "lyon")

	w := do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(paris.ID), fmt.Sprint(lyon.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: %d (%s)", w.Code, w.Body)
	}

	body := do(t, h, "GET", "/admin/machines/list", cookies, nil).Body.String()
	for _, ep := range []*store.Endpoint{paris, lyon} {
		want := fmt.Sprintf("/admin/peer?endpoint=%d&key=", ep.ID)
		if !strings.Contains(body, want) {
			t.Errorf("no live-status link for %s (%q)", ep.Name, want)
		}
	}
	if strings.Contains(body, ">Status</button>") {
		t.Error("a multi-site machine should name each endpoint, not offer one unlabelled Status")
	}
}

// A row shows what the machine is actually doing: current rates and a short
// curve, built from the same reports the status page uses.
func TestAdminMachinesShowsTraffic(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(9)}, "host_port": {"vpn:51820"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: %d", w.Code)
	}
	ep := endpointByName(t, srv, "paris")
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: %d (%s)", w.Code, w.Body)
	}

	// Three reports 10s apart; over the last interval, 1000 bytes down and 500
	// up → 100 and 50 B/s, and two intervals make a curve.
	now := time.Now()
	for i, c := range []struct{ rx, tx int64 }{{0, 0}, {200, 100}, {1200, 600}} {
		at := now.Add(time.Duration(i-2) * 10 * time.Second)
		if err := srv.store.ReplaceStatus(ep.ID, []store.StatusPeer{
			{PublicKey: key(1), LastHandshake: at, RX: c.rx, TX: c.tx},
		}, at); err != nil {
			t.Fatal(err)
		}
	}

	body := do(t, h, "GET", "/admin/machines/list", cookies, nil).Body.String()
	if strings.Contains(body, "? Unknown") {
		t.Fatal("the hub reported just now, so the row must not read Unknown")
	}
	if !strings.Contains(body, "↓100 B/s ↑50 B/s") {
		t.Error("the row does not show the current transfer rates")
	}
	if !strings.Contains(body, "<polyline") {
		t.Error("the row has no sparkline")
	}
}

// A rate computed from reports that stopped arriving is not a current rate:
// when the hub goes quiet the row says so instead of showing both at once.
func TestAdminMachinesHidesTrafficWhenHubIsQuiet(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(9)}, "host_port": {"vpn:51820"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: %d", w.Code)
	}
	ep := endpointByName(t, srv, "paris")
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: %d (%s)", w.Code, w.Body)
	}

	// Busy traffic, but the last report is an hour old.
	old := time.Now().Add(-time.Hour)
	for i, c := range []struct{ rx, tx int64 }{{0, 0}, {200, 100}, {1200, 600}} {
		at := old.Add(time.Duration(i) * 10 * time.Second)
		if err := srv.store.ReplaceStatus(ep.ID, []store.StatusPeer{
			{PublicKey: key(1), LastHandshake: at, RX: c.rx, TX: c.tx},
		}, at); err != nil {
			t.Fatal(err)
		}
	}

	body := do(t, h, "GET", "/admin/machines/list", cookies, nil).Body.String()
	if !strings.Contains(body, "? Unknown") {
		t.Error("a machine whose hub stopped reporting should not be called offline")
	}
	if strings.Contains(body, "B/s") {
		t.Error("a rate from an old report is not a current rate and must not be shown")
	}
	if !strings.Contains(body, "paris last reported") {
		t.Error("the tooltip should name the silent endpoint")
	}
}

// TestKeyChangeRequiresReapproval: a new public key always goes back through an
// administrator. For an active machine that keeps an unreviewed key off every
// concentrator; for a disabled one it stops "enable" from putting the new key
// into service as if it were the device that was disabled.
func TestKeyChangeRequiresReapproval(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	w := do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create endpoint: got %d (%s)", w.Code, w.Body)
	}
	eps, _ := srv.store.ListEndpoints()
	epID := fmt.Sprint(eps[0].ID)

	// The session is "admin", so this machine is also editable as its owner.
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"admin"}, "name": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {epID},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: got %d (%s)", w.Code, w.Header().Get("Location"))
	}
	machines, _ := srv.store.ListMachines()
	mID := machines[0].ID
	status := func() string {
		t.Helper()
		m, err := srv.store.GetMachine(mID)
		if err != nil {
			t.Fatal(err)
		}
		return m.Status
	}
	userEdit := func(k string) {
		t.Helper()
		w := do(t, h, "POST", fmt.Sprintf("/machines/%d", mID), cookies, url.Values{
			"csrf": {csrf}, "name": {"laptop"}, "public_key": {k},
		})
		if w.Code != http.StatusSeeOther || strings.Contains(w.Header().Get("Location"), "err=") {
			t.Fatalf("user edit: got %d %q", w.Code, w.Header().Get("Location"))
		}
	}

	// Active machine: a new key sends it back to pending.
	userEdit(key(3))
	if got := status(); got != store.StatusPending {
		t.Fatalf("active machine with a new key is %q, want pending", got)
	}

	// Approve it again, then disable it.
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d", mID), cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "public_key": {key(3)},
		"address": {"10.0.0.5"}, "endpoint_ids": {epID},
	})
	if got := status(); w.Code != http.StatusSeeOther || got != store.StatusActive {
		t.Fatalf("re-approve: got %d, status %q", w.Code, got)
	}
	do(t, h, "POST", fmt.Sprintf("/admin/machines/%d/disable", mID), cookies, url.Values{"csrf": {csrf}})
	if got := status(); got != store.StatusDisabled {
		t.Fatalf("disable: status %q", got)
	}

	// Disabled machine: a new key sends it to pending too, so "enable" can no
	// longer bring it back with that key.
	userEdit(key(4))
	if got := status(); got != store.StatusPending {
		t.Fatalf("disabled machine with a new key is %q, want pending", got)
	}
	w = do(t, h, "POST", fmt.Sprintf("/admin/machines/%d/enable", mID), cookies, url.Values{"csrf": {csrf}})
	if !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("enable after a key change should be refused, got %q", w.Header().Get("Location"))
	}
	if got := status(); got != store.StatusPending {
		t.Errorf("after enable: status %q, want pending", got)
	}
	active, _ := srv.store.ActiveMachinesForEndpoint(eps[0].ID)
	if len(active) != 0 {
		t.Errorf("the unreviewed key is served to the concentrator: %+v", active[0])
	}

	// Without a key change, an edit leaves the status alone.
	userEdit(key(4))
	if got := status(); got != store.StatusPending {
		t.Errorf("edit without key change moved the machine to %q", got)
	}
}

// TestLoginRateLimitFoldsUsername: the per-username limit must count every way
// of typing one login together. The directory binds "Alice", " alice" and
// "alice  " as the same account, so a fresh bucket per spelling would let a
// password guesser spread over many source IPs go unthrottled.
func TestLoginRateLimitFoldsUsername(t *testing.T) {
	_, h, _, _ := testServer(t)

	variants := []string{"alice", "Alice", " alice", "alice ", "ALICE", "  alice", "aLiCe", "alice  ", " ALICE ", "Alice  "}
	attempt := func(i int, uid string) string {
		t.Helper()
		form := url.Values{"uid": {uid}, "password": {"guess"}}
		r := httptest.NewRequest("POST", "/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// A different source address each time, so only the per-user limit applies.
		r.RemoteAddr = fmt.Sprintf("198.51.100.%d:4242", i+1)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Header().Get("Location")
	}
	for i, uid := range variants {
		if loc := attempt(i, uid); strings.Contains(loc, "Too+many") {
			t.Fatalf("attempt %d (%q) throttled within the burst", i+1, uid)
		}
	}
	if loc := attempt(len(variants), "  aLICE"); !strings.Contains(loc, "Too+many") {
		t.Errorf("one more spelling of the same login was not throttled: %q", loc)
	}
}

// TestMachineNameLength: names are capped, at every write path that takes one.
func TestMachineNameLength(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)

	long := strings.Repeat("é", maxNameLen+1) // counted in characters, not bytes
	w := do(t, h, "POST", "/machines", cookies, url.Values{
		"csrf": {csrf}, "name": {long}, "public_key": {key(1)},
	})
	if !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("a %d-character name was accepted", maxNameLen+1)
	}
	w = do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {long}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {"1"},
	})
	if !strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("a %d-character owner was accepted", maxNameLen+1)
	}
	if ms, _ := srv.store.ListMachines(); len(ms) != 0 {
		t.Fatalf("over-long labels stored: %d machines", len(ms))
	}

	w = do(t, h, "POST", "/machines", cookies, url.Values{
		"csrf": {csrf}, "name": {long[:len(long)-len("é")]}, "public_key": {key(1)},
	})
	if strings.Contains(w.Header().Get("Location"), "err=") {
		t.Errorf("a %d-character name was refused: %q", maxNameLen, w.Header().Get("Location"))
	}
}

// TestAddMachinePendingCap: adding a machine by hand is held to the same
// per-user pending cap as self-enrollment.
func TestAddMachinePendingCap(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	srv.cfg.MaxPendingPerUser = 1

	add := func(k string) string {
		t.Helper()
		return do(t, h, "POST", "/machines", cookies, url.Values{
			"csrf": {csrf}, "name": {"laptop"}, "public_key": {k},
		}).Header().Get("Location")
	}
	if loc := add(key(1)); strings.Contains(loc, "err=") {
		t.Fatalf("first machine refused: %q", loc)
	}
	if loc := add(key(2)); !strings.Contains(loc, "err=") {
		t.Errorf("second pending machine accepted over a cap of 1: %q", loc)
	}
	if n, _ := srv.store.CountPendingByOwner("admin"); n != 1 {
		t.Errorf("%d pending machines, want 1", n)
	}
}

// TestUserDeleteIsAudited: a machine removed by its owner leaves the same
// audit trail as one removed by an administrator.
func TestUserDeleteIsAudited(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/machines", cookies, url.Values{
		"csrf": {csrf}, "name": {"laptop"}, "public_key": {key(1)},
	})
	ms, _ := srv.store.ListMachines()
	if len(ms) != 1 {
		t.Fatalf("expected 1 machine, got %d", len(ms))
	}
	w := do(t, h, "POST", fmt.Sprintf("/machines/%d/delete", ms[0].ID), cookies, url.Values{"csrf": {csrf}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("delete: got %d", w.Code)
	}
	entries, _ := srv.store.ListAudit(10)
	if len(entries) == 0 || entries[0].Action != "machine.delete" || entries[0].Target != "admin/laptop" {
		t.Errorf("audit = %+v, want machine.delete admin/laptop", entries)
	}
}

// TestLoginBodyCapped: the login form is read through the same body cap as the
// authenticated routes.
func TestLoginBodyCapped(t *testing.T) {
	_, h, _, _ := testServer(t)
	body := "uid=alice&password=x&pad=" + strings.Repeat("a", maxFormBytes)
	r := httptest.NewRequest("POST", "/login", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if loc := w.Header().Get("Location"); !strings.Contains(loc, "Missing+credentials") {
		t.Errorf("an oversized login body was parsed: %d %q", w.Code, loc)
	}
}

func TestAccessLogKeepsEncodedNewlines(t *testing.T) {
	srv, _, _, _ := testServer(t)
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	h := srv.accessLog(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/x%0A1.2.3.4%20GET%20/admin", nil))

	out := strings.TrimSuffix(buf.String(), "\n")
	if strings.Contains(out, "\n") {
		t.Fatalf("access log split into several lines: %q", buf.String())
	}
	if !strings.Contains(out, "/x%0A1.2.3.4%20GET%20/admin") {
		t.Errorf("access log = %q, want the escaped path", out)
	}
}

func TestAlertsWebhookPendingMachine(t *testing.T) {
	ch := make(chan alertPayload, 4)
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p alertPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode webhook payload: %v", err)
		}
		ch <- p
	}))
	defer ws.Close()

	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"},
		AlertWebhookURL: ws.URL, BaseURL: "https://wgroster.example.com/"}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	next := func() alertPayload {
		t.Helper()
		select {
		case p := <-ch:
			return p
		case <-time.After(3 * time.Second):
			t.Fatal("no webhook call received")
		}
		return alertPayload{}
	}
	quiet := func() {
		t.Helper()
		select {
		case p := <-ch:
			t.Errorf("unexpected webhook call: %+v", p)
		case <-time.After(300 * time.Millisecond):
		}
	}

	m := &store.Machine{OwnerUID: "bob", Name: "phone", PublicKey: key(1)}
	if err := st.CreateMachine(m); err != nil {
		t.Fatal(err)
	}

	firing := map[alertKey]string{}
	srv.evalAlerts(context.Background(), firing)
	p := next()
	if p.Type != "pending" || p.Status != "firing" || p.Machine != "bob/phone" || p.Endpoint != "" {
		t.Errorf("unexpected alert payload: %+v", p)
	}
	if want := `machine "phone" of "bob" is awaiting approval — review at https://wgroster.example.com/admin/machines`; p.Detail != want {
		t.Errorf("detail = %q, want %q", p.Detail, want)
	}

	// Still pending: no repeat.
	srv.evalAlerts(context.Background(), firing)
	quiet()

	// Approved: the alert resolves.
	if err := st.ApproveMachine(m.ID, "10.0.0.5", nil, "admin"); err != nil {
		t.Fatal(err)
	}
	srv.evalAlerts(context.Background(), firing)
	p = next()
	if p.Type != "pending" || p.Status != "resolved" || p.Machine != "bob/phone" {
		t.Errorf("unexpected alert payload: %+v", p)
	}
	quiet()
}

// TestNavPendingBadge: admins see how many machines await approval next to
// the Machines nav link, on every page; regular users never see the badge.
func TestNavPendingBadge(t *testing.T) {
	srv, h, cookies, _ := testServer(t)
	const badge = "awaiting approval)"

	if body := do(t, h, "GET", "/", cookies, nil).Body.String(); strings.Contains(body, badge) {
		t.Error("badge shown with no pending machine")
	}

	for i, uid := range []string{"alice", "bob"} {
		if err := srv.store.CreateMachine(&store.Machine{OwnerUID: uid, Name: "laptop", PublicKey: key(byte(10 + i))}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/", "/admin/endpoints"} {
		body := do(t, h, "GET", path, cookies, nil).Body.String()
		if !strings.Contains(body, "(2 awaiting approval)") {
			t.Errorf("GET %s: admin nav lacks the pending count of 2", path)
		}
	}

	// The page's own "N pending approvals" badge links to the Pending filter.
	if body := do(t, h, "GET", "/admin/machines", cookies, nil).Body.String(); !strings.Contains(body, `href="/admin/machines?filter=pending"`) {
		t.Error("machines page: pending badge does not link to the Pending filter")
	}

	rec := httptest.NewRecorder()
	if _, err := srv.sess.Issue(rec, "bob", "", false, false); err != nil {
		t.Fatal(err)
	}
	if body := do(t, h, "GET", "/", rec.Result().Cookies(), nil).Body.String(); strings.Contains(body, badge) {
		t.Error("non-admin sees the pending badge")
	}
}

// TestDashboardAddPanel: the "Add a device" panel starts open for a user with
// no machine and collapsed once they have one, and a pending machine tells
// its owner what happens next.
func TestDashboardAddPanel(t *testing.T) {
	srv, h, cookies, _ := testServer(t)

	body := do(t, h, "GET", "/", cookies, nil).Body.String()
	if !strings.Contains(body, `aria-expanded="true"`) || strings.Contains(body, `class="card mb-8 hidden"`) {
		t.Error("no machine yet: the add panel should start open")
	}

	if err := srv.store.CreateMachine(&store.Machine{OwnerUID: "admin", Name: "laptop", PublicKey: key(20)}); err != nil {
		t.Fatal(err)
	}
	body = do(t, h, "GET", "/", cookies, nil).Body.String()
	if !strings.Contains(body, `aria-expanded="false"`) || !strings.Contains(body, `class="card mb-8 hidden"`) {
		t.Error("with a machine: the add panel should start collapsed")
	}
	if !strings.Contains(body, "An administrator will review it") {
		t.Error("pending machine lacks the what-happens-next hint")
	}
}

// TestOwnMachineConfigHelpers: on their own machine, the owner gets the
// private-key completion helpers and per-OS install instructions.
func TestOwnMachineConfigHelpers(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	eps, _ := srv.store.ListEndpoints()
	// The session is "admin", and so is the owner here.
	do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"admin"}, "name": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(eps[0].ID)},
	})
	machines, _ := srv.store.ListMachines()
	if len(machines) != 1 {
		t.Fatalf("expected 1 machine, got %d", len(machines))
	}
	body := do(t, h, "GET", fmt.Sprintf("/machines/%d/config", machines[0].ID), cookies, nil).Body.String()
	for _, want := range []string{`id="privkey"`, "Download ready-to-use .conf", "data-os-tabs", `id="os-panel-windows"`} {
		if !strings.Contains(body, want) {
			t.Errorf("own config page missing %q", want)
		}
	}
}

// TestAdminDestructiveActionsUI: disable/delete sit in a per-row menu with
// confirmations that name what they act on, and the endpoint upload token is
// only ever rendered inside a blurred .secret span.
func TestAdminDestructiveActionsUI(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)},
		"host_port": {"vpn-par:51820"}, "allowed_ips": {"192.168.1.0/24"},
	})
	eps, _ := srv.store.ListEndpoints()
	ep := eps[0]
	do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"bob"}, "name": {"laptop"},
		"public_key": {key(1)}, "address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(ep.ID)},
	})

	body := do(t, h, "GET", "/admin/machines", cookies, nil).Body.String()
	for _, want := range []string{
		`aria-label="More actions for laptop"`,
		"Disable laptop (bob)?",
		"Delete laptop (bob)? It is removed from every concentrator's expected peer list and its address 10.0.0.5 is released.",
	} {
		if !strings.Contains(body, want) {
			i := strings.Index(body, "Delete laptop")
			t.Errorf("machines page missing %q (rendered: %.200q)", want, body[max(i, 0):])
		}
	}

	body = do(t, h, "GET", "/admin/endpoints", cookies, nil).Body.String()
	if !strings.Contains(body, "Delete endpoint paris? 1 active machine connects through it") {
		t.Error("endpoint delete confirmation does not say how many machines it affects")
	}
	tok := ep.UploadToken
	if tok == "" {
		t.Fatal("endpoint has no upload token")
	}
	all, masked := strings.Count(body, tok), strings.Count(body, `<span class="secret">`+tok+`</span>`)
	if all == 0 || all != masked {
		t.Errorf("upload token rendered %d times, only %d of them blurred", all, masked)
	}
}

// TestAccountMenu: the avatar opens a menu that says who is signed in and
// how (administrator, local account), offers a password change only to the
// local account, and switches the theme through a radio group.
func TestAccountMenu(t *testing.T) {
	srv, h, cookies, _ := testServer(t) // local administrator "admin"
	body := do(t, h, "GET", "/", cookies, nil).Body.String()
	for _, want := range []string{"Account menu for admin", ">Administrator<", ">Local account<", `data-dialog="change-password"`, `role="radiogroup"`, `role="radio" data-theme="dark"`} {
		if !strings.Contains(body, want) {
			t.Errorf("local admin menu missing %q", want)
		}
	}

	rec := httptest.NewRecorder()
	if _, err := srv.sess.Issue(rec, "bob", "Bob Durand", false, false); err != nil {
		t.Fatal(err)
	}
	body = do(t, h, "GET", "/", rec.Result().Cookies(), nil).Body.String()
	if !strings.Contains(body, "Account menu for Bob Durand") {
		t.Error("directory user menu does not name the user")
	}
	for _, unwanted := range []string{">Administrator<", ">Local account<", `data-dialog="change-password"`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("directory user menu shows %q", unwanted)
		}
	}
}

// TestExpectedPeersIPv6HostRoute: a machine in an IPv6 pool is announced to
// its concentrator as a /128, not with the IPv4 /32 that once was appended to
// every address (fd00::5/32 would route a /32 of the IPv6 space to it).
func TestExpectedPeersIPv6HostRoute(t *testing.T) {
	srv, h, cookies, csrf := testServer(t)
	pool, err := ipam.New("10.0.0.0/16", "fd00::/64")
	if err != nil {
		t.Fatal(err)
	}
	srv.pool = pool
	do(t, h, "POST", "/admin/endpoints", cookies, url.Values{
		"csrf": {csrf}, "name": {"paris"}, "public_key": {key(2)}, "host_port": {"vpn:51820"},
	})
	eps, _ := srv.store.ListEndpoints()
	w := do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"bob"}, "name": {"v6"}, "public_key": {key(1)},
		"address": {"fd00::5"}, "endpoint_ids": {fmt.Sprint(eps[0].ID)},
	})
	if loc := w.Header().Get("Location"); strings.Contains(loc, "err=") {
		t.Fatalf("create IPv6 machine: %q", loc)
	}
	r := httptest.NewRequest("GET", fmt.Sprintf("/api/endpoints/%d/expected-peers?format=wg", eps[0].ID), nil)
	r.Header.Set("Authorization", "Bearer "+eps[0].UploadToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if body := rec.Body.String(); !strings.Contains(body, "AllowedIPs = fd00::5/128\n") {
		t.Errorf("expected peers do not announce fd00::5/128:\n%s", body)
	}
}
