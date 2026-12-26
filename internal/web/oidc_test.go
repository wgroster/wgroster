package web

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wgroster/wgroster/internal/config"
	"github.com/wgroster/wgroster/internal/ipam"
	"github.com/wgroster/wgroster/internal/ldap"
	"github.com/wgroster/wgroster/internal/store"
)

// fakeIdP is a minimal OpenID provider: discovery, JWKS, and a token endpoint
// that checks PKCE and returns an RS256 ID token with the claims under test.
type fakeIdP struct {
	t   *testing.T
	srv *httptest.Server
	key *rsa.PrivateKey

	mu        sync.Mutex
	claims    map[string]any // extra claims for the next token
	badNonce  bool
	challenge map[string]string // code -> PKCE challenge
	nonce     map[string]string // code -> nonce
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{t: t, key: k, challenge: map[string]string{}, nonce: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                p.srv.URL,
			"authorization_endpoint":                p.srv.URL + "/authorize",
			"token_endpoint":                        p.srv.URL + "/token",
			"jwks_uri":                              p.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, r *http.Request) {
		b64 := base64.RawURLEncoding.EncodeToString
		json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": "k1", "alg": "RS256", "use": "sig",
			"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", p.token)
	// Avatars for the picture claim: an image, something else, a redirect.
	mux.HandleFunc("GET /avatar.png", func(w http.ResponseWriter, r *http.Request) { w.Write(testPNG(t)) })
	mux.HandleFunc("GET /page", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("<html>not an image</html>")) })
	mux.HandleFunc("GET /moved", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/avatar.png", http.StatusFound) })
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

// authorize plays the user approving at the provider: it records what the
// portal sent and returns the code the browser would bring back.
func (p *fakeIdP) authorize(location string) (code, state string) {
	p.t.Helper()
	u, err := url.Parse(location)
	if err != nil || !strings.HasPrefix(location, p.srv.URL+"/authorize") {
		p.t.Fatalf("unexpected authorize redirect %q", location)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		p.t.Fatalf("authorize request lacks PKCE or nonce: %s", u.RawQuery)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code = "code-" + q.Get("state")[:8]
	p.challenge[code] = q.Get("code_challenge")
	p.nonce[code] = q.Get("nonce")
	return code, q.Get("state")
}

func (p *fakeIdP) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	code := r.FormValue("code")
	p.mu.Lock()
	defer p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
	if want, ok := p.challenge[code]; !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != want {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	delete(p.challenge, code)
	now := time.Now()
	claims := map[string]any{
		"iss": p.srv.URL, "aud": "wgroster", "sub": "sub-1",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": p.nonce[code],
	}
	if p.badNonce {
		claims["nonce"] = "something-else"
	}
	for k, v := range p.claims {
		claims[k] = v
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": p.sign(claims),
	})
}

func (p *fakeIdP) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	in := enc(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"}) + "." + enc(claims)
	h := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, h[:])
	if err != nil {
		p.t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// oidcServer builds a portal whose only sign-in method is the fake provider,
// unless edit adds more.
func oidcServer(t *testing.T, edit func(*config.Config)) (*Server, http.Handler, *fakeIdP) {
	t.Helper()
	idp := newFakeIdP(t)
	st, err := store.Open(t.TempDir() + "/test.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := &config.Config{
		SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"}, BaseURL: "http://x",
		OIDC: config.OIDC{
			Issuer: idp.srv.URL, ClientID: "wgroster", ClientSecret: "s", RedirectURL: "http://x/oidc/callback",
			Scopes: []string{"profile"}, UsernameClaim: "preferred_username", NameClaim: "name",
			GroupsClaim: "groups", AdminGroups: []string{"vpn-admins"}, ButtonLabel: "Sign in with Acme",
		},
	}
	if edit != nil {
		edit(cfg)
	}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.Handler(), idp
}

// oidcLogin runs the browser side of the flow and returns the callback response.
// tamper may change the callback query before it is sent.
func oidcLogin(t *testing.T, h http.Handler, idp *fakeIdP, tamper func(url.Values)) *httptest.ResponseRecorder {
	t.Helper()
	w := do(t, h, "GET", "/login/oidc", nil, nil)
	if w.Code != http.StatusFound {
		t.Fatalf("start: got %d (%s)", w.Code, w.Body)
	}
	code, state := idp.authorize(w.Header().Get("Location"))
	q := url.Values{"code": {code}, "state": {state}}
	if tamper != nil {
		tamper(q)
	}
	return do(t, h, "GET", "/oidc/callback?"+q.Encode(), w.Result().Cookies(), nil)
}

func sessionOf(t *testing.T, srv *Server, w *httptest.ResponseRecorder) (uid, name string, admin, ok bool) {
	t.Helper()
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range w.Result().Cookies() {
		r.AddCookie(c)
	}
	sess, err := srv.sess.Read(r)
	if err != nil {
		return "", "", false, false
	}
	return sess.UID, sess.Name, sess.Admin, true
}

func TestOIDCLogin(t *testing.T) {
	srv, h, idp := oidcServer(t, nil)
	idp.claims = map[string]any{"preferred_username": "alice", "name": "Alice Example", "groups": []string{"staff", "vpn-admins"}}

	w := oidcLogin(t, h, idp, nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("callback: got %d to %q", w.Code, w.Header().Get("Location"))
	}
	uid, name, admin, ok := sessionOf(t, srv, w)
	if !ok || uid != "alice" || name != "Alice Example" || !admin {
		t.Fatalf("session = %q %q admin=%v ok=%v", uid, name, admin, ok)
	}

	// The flow cookie is single use: replaying the callback fails.
	for _, c := range w.Result().Cookies() {
		if c.Name == oidcFlowCookie && c.MaxAge >= 0 {
			t.Fatalf("flow cookie not cleared: %+v", c)
		}
	}
}

func TestOIDCNonAdmin(t *testing.T) {
	srv, h, idp := oidcServer(t, nil)
	idp.claims = map[string]any{"preferred_username": "bob", "groups": "staff"}
	w := oidcLogin(t, h, idp, nil)
	uid, _, admin, ok := sessionOf(t, srv, w)
	if !ok || uid != "bob" || admin {
		t.Fatalf("session = %q admin=%v ok=%v", uid, admin, ok)
	}
}

func TestOIDCRejected(t *testing.T) {
	cases := []struct {
		name   string
		edit   func(*config.Config)
		claims map[string]any
		idp    func(*fakeIdP)
		tamper func(url.Values)
	}{
		{name: "wrong state", tamper: func(q url.Values) { q.Set("state", "forged") }},
		{name: "provider error", tamper: func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }},
		{name: "wrong code", tamper: func(q url.Values) { q.Set("code", "nope") }},
		{name: "nonce mismatch", idp: func(p *fakeIdP) { p.badNonce = true }},
		{name: "no username claim", claims: map[string]any{"name": "Nobody"}},
		{name: "unsafe username", claims: map[string]any{"preferred_username": "../admin"}},
		{name: "not in allowed groups",
			edit:   func(c *config.Config) { c.OIDC.AllowedGroups = []string{"vpn-users"} },
			claims: map[string]any{"preferred_username": "carol", "groups": []string{"staff"}}},
		{name: "local admin name",
			edit:   func(c *config.Config) { c.LocalAdmin = config.LocalAdmin{Username: "root", Password: "pw"} },
			claims: map[string]any{"preferred_username": "root"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, h, idp := oidcServer(t, tc.edit)
			idp.claims = map[string]any{"preferred_username": "alice"}
			if tc.claims != nil {
				idp.claims = tc.claims
			}
			if tc.idp != nil {
				tc.idp(idp)
			}
			w := oidcLogin(t, h, idp, tc.tamper)
			if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login?err=") {
				t.Fatalf("got %d to %q, want a login error", w.Code, w.Header().Get("Location"))
			}
			if _, _, _, ok := sessionOf(t, srv, w); ok {
				t.Fatal("a session was issued")
			}
		})
	}
}

func TestOIDCCallbackWithoutFlowCookie(t *testing.T) {
	srv, h, idp := oidcServer(t, nil)
	idp.claims = map[string]any{"preferred_username": "alice"}
	w := do(t, h, "GET", "/login/oidc", nil, nil)
	code, state := idp.authorize(w.Header().Get("Location"))
	// Login CSRF: the attacker's code and state arrive in a browser that never
	// started the flow.
	w = do(t, h, "GET", "/oidc/callback?"+url.Values{"code": {code}, "state": {state}}.Encode(), nil, nil)
	if !strings.HasPrefix(w.Header().Get("Location"), "/login?err=") {
		t.Fatalf("got %d to %q", w.Code, w.Header().Get("Location"))
	}
	if _, _, _, ok := sessionOf(t, srv, w); ok {
		t.Fatal("a session was issued")
	}
}

func TestOIDCLoginPage(t *testing.T) {
	_, h, _ := oidcServer(t, nil)
	body := do(t, h, "GET", "/login", nil, nil).Body.String()
	if !strings.Contains(body, `href="/login/oidc"`) || !strings.Contains(body, "Sign in with Acme") {
		t.Fatal("SSO button missing")
	}
	if strings.Contains(body, `name="password"`) {
		t.Fatal("password form shown without LDAP or local admin")
	}

	if strings.Contains(body, `href="/login?local=1"`) {
		t.Fatal("link to a password form that does not exist")
	}

	// With a password method too, SSO is the way in: the form waits behind a
	// link, and unfolds at /login?local=1 (a bookmarkable way in).
	_, h, _ = oidcServer(t, func(c *config.Config) { c.LocalAdmin = config.LocalAdmin{Username: "root", Password: "pw"} })
	body = do(t, h, "GET", "/login", nil, nil).Body.String()
	if !strings.Contains(body, `href="/login/oidc"`) || !strings.Contains(body, `href="/login?local=1"`) {
		t.Fatal("want the SSO button and the link to the password form")
	}
	if strings.Contains(body, `name="password"`) {
		t.Fatal("password form unfolded although SSO is configured")
	}
	body = do(t, h, "GET", "/login?local=1", nil, nil).Body.String()
	if !strings.Contains(body, `href="/login/oidc"`) || !strings.Contains(body, `name="password"`) || strings.Contains(body, `href="/login?local=1"`) {
		t.Fatal("/login?local=1: want the SSO button and the unfolded form, without the link")
	}

	// A failed password sign-in comes back to the unfolded form, its error shown.
	w := do(t, h, "POST", "/login", nil, url.Values{"uid": {"root"}, "password": {"wrong"}})
	loc := w.Header().Get("Location")
	if !strings.HasPrefix(loc, "/login?local=1&err=") {
		t.Fatalf("failed sign-in redirected to %q, want the unfolded form", loc)
	}
	body = do(t, h, "GET", loc, nil, nil).Body.String()
	if !strings.Contains(body, `name="password"`) || !strings.Contains(body, "Invalid credentials") {
		t.Error("after a failed sign-in: want the unfolded form and the error")
	}
}

func TestOIDCDisabledRoutes(t *testing.T) {
	_, h, _, _ := testServer(t)
	for _, p := range []string{"/login/oidc", "/oidc/callback?code=x&state=y"} {
		if w := do(t, h, "GET", p, nil, nil); w.Code != http.StatusNotFound {
			t.Errorf("%s: got %d, want 404", p, w.Code)
		}
	}
	if strings.Contains(do(t, h, "GET", "/login", nil, nil).Body.String(), "/login/oidc") {
		t.Error("SSO button shown while OIDC is off")
	}
}

// With ldap.password_login off, the password form only serves the local admin
// and never reaches the directory.
func TestLDAPPasswordLoginDisabled(t *testing.T) {
	off := false
	ldapLookupsOnly := func(c *config.Config) {
		// Unreachable on purpose: a bind attempt would show as "Authentication error".
		c.LDAP = config.LDAP{URL: "ldap://127.0.0.1:1", BindDNPattern: "uid=%s,dc=x", PasswordLogin: &off}
	}
	_, h, _ := oidcServer(t, ldapLookupsOnly)
	if strings.Contains(do(t, h, "GET", "/login", nil, nil).Body.String(), `name="password"`) {
		t.Error("password form shown with neither LDAP password login nor local admin")
	}

	srv, h, _ := oidcServer(t, func(c *config.Config) {
		ldapLookupsOnly(c)
		c.LocalAdmin = config.LocalAdmin{Username: "root", Password: "pw"}
	})
	if !strings.Contains(do(t, h, "GET", "/login?local=1", nil, nil).Body.String(), `name="password"`) {
		t.Error("password form missing for the local admin")
	}
	w := do(t, h, "POST", "/login", nil, url.Values{"uid": {"alice"}, "password": {"s3cret"}})
	if loc := w.Header().Get("Location"); !strings.HasPrefix(loc, "/login?local=1&err=Invalid+credentials&sig=") {
		t.Errorf("directory user: redirected to %q, want invalid credentials", loc)
	}
	w = do(t, h, "POST", "/login", nil, url.Values{"uid": {"root"}, "password": {"pw"}})
	if uid, _, _, ok := sessionOf(t, srv, w); !ok || uid != "root" {
		t.Errorf("local admin login failed: %d %q", w.Code, w.Header().Get("Location"))
	}
}

// TestOIDCIdentityBinding: a login is bound to the provider subject of its
// first SSO sign-in. Another account presenting the same login later — in any
// case, since logins compare folded — is refused and audited, as is the bound
// account under a new login, until an administrator unbinds the login.
func TestOIDCIdentityBinding(t *testing.T) {
	srv, h, idp := oidcServer(t, nil)
	signIn := func(login, sub string) *httptest.ResponseRecorder {
		t.Helper()
		idp.claims = map[string]any{"preferred_username": login, "sub": sub, "groups": []string{"vpn-admins"}}
		return oidcLogin(t, h, idp, nil)
	}
	refused := func(w *httptest.ResponseRecorder) bool {
		_, _, _, ok := sessionOf(t, srv, w)
		return !ok && strings.HasPrefix(w.Header().Get("Location"), "/login?err=")
	}

	if w := signIn("alice", "sub-alice"); refused(w) {
		t.Fatal("first sign-in of alice refused")
	}
	if w := signIn("alice", "sub-alice"); refused(w) {
		t.Fatal("second sign-in of alice with her own subject refused")
	}
	// Mallory edits her username at the provider to take Alice's account.
	for _, login := range []string{"alice", "Alice", " ALICE "} {
		if w := signIn(login, "sub-mallory"); !refused(w) {
			t.Errorf("another subject signed in as %q", login)
		}
	}
	// Alice's own account renamed at the provider does not become a new login.
	if w := signIn("alice2", "sub-alice"); !refused(w) {
		t.Error("the bound subject signed in under another login")
	}
	entries, err := srv.store.FindAudit(store.AuditFilter{Action: "oidc.identity_refused"}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Errorf("%d oidc.identity_refused audit entries, want 4", len(entries))
	}

	// An account recreated at the provider: the administrator unbinds the login.
	if found, err := srv.store.UnbindOIDCIdentity("alice"); err != nil || !found {
		t.Fatalf("unbind: found=%v err=%v", found, err)
	}
	if w := signIn("alice", "sub-alice-new"); refused(w) {
		t.Error("sign-in refused after the login was unbound")
	}
}

// testPNG is a tiny valid PNG.
func testPNG(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// avatarOf fetches /avatar/{uid} with the session of a sign-in response.
func avatarOf(t *testing.T, h http.Handler, signIn *httptest.ResponseRecorder, uid string) []byte {
	t.Helper()
	w := do(t, h, "GET", "/avatar/"+uid, signIn.Result().Cookies(), nil)
	if w.Code != http.StatusOK {
		return nil
	}
	return w.Body.Bytes()
}

// TestOIDCPictureAvatar: without a directory photo, the avatar comes from the
// picture claim — downloaded only from the issuer's host or oidc.picture_hosts,
// only when it is an image and not behind a redirect. A picture that cannot be
// used leaves the avatar cached by an earlier sign-in in place.
func TestOIDCPictureAvatar(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(testPNG(t)) }))
	t.Cleanup(other.Close)

	for _, tc := range []struct {
		name    string
		picture func(issuer string) string
		hosts   []string
		want    bool
	}{
		{name: "issuer host", picture: func(i string) string { return i + "/avatar.png" }, want: true},
		{name: "other host", picture: func(string) string { return other.URL + "/x.png" }},
		{name: "other host allowed", picture: func(string) string { return other.URL + "/x.png" }, hosts: []string{"127.0.0.1"}, want: true},
		{name: "not an image", picture: func(i string) string { return i + "/page" }},
		{name: "redirect", picture: func(i string) string { return i + "/moved" }},
		{name: "not a URL", picture: func(string) string { return "avatar.png" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, h, idp := oidcServer(t, func(c *config.Config) { c.OIDC.PictureHosts = tc.hosts })
			idp.claims = map[string]any{"preferred_username": "alice", "picture": tc.picture(idp.srv.URL)}
			w := oidcLogin(t, h, idp, nil)
			if _, _, _, ok := sessionOf(t, srv, w); !ok {
				t.Fatalf("sign-in failed: %q", w.Header().Get("Location"))
			}
			got := avatarOf(t, h, w, "alice")
			if tc.want && !bytes.Equal(got, testPNG(t)) {
				t.Errorf("avatar = %d bytes, want the provider's picture", len(got))
			}
			if !tc.want && got != nil {
				t.Errorf("avatar served (%d bytes), want none", len(got))
			}
		})
	}

	t.Run("unusable picture keeps the cached avatar", func(t *testing.T) {
		srv, h, idp := oidcServer(t, nil)
		idp.claims = map[string]any{"preferred_username": "alice", "picture": idp.srv.URL + "/avatar.png"}
		oidcLogin(t, h, idp, nil)
		idp.claims = map[string]any{"preferred_username": "alice", "name": "Alice Renamed", "picture": idp.srv.URL + "/page"}
		w := oidcLogin(t, h, idp, nil)
		if got := avatarOf(t, h, w, "alice"); !bytes.Equal(got, testPNG(t)) {
			t.Errorf("avatar = %d bytes after an unusable picture, want the cached one", len(got))
		}
		if name, _, _, _, err := srv.store.UserProfileMeta("alice"); err != nil || name != "Alice Renamed" {
			t.Errorf("name = %q (%v), want it refreshed all the same", name, err)
		}
	})
}
