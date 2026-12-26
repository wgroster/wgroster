package web

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/wgroster/wgroster/internal/auth"
	"github.com/wgroster/wgroster/internal/ldap"
	"github.com/wgroster/wgroster/internal/oidc"
	"github.com/wgroster/wgroster/internal/store"
)

const (
	// The flow cookie carries state, nonce and PKCE verifier from the redirect
	// to the provider until the callback. It binds the callback to the browser
	// that started the flow, which is what stops login CSRF.
	oidcFlowCookie       = "wg_oidc"
	oidcFlowCookieSecure = "__Host-wg_oidc"
	oidcFlowTTL          = 10 * time.Minute
	oidcExchangeTimeout  = 15 * time.Second
)

// oidcFlow is the signed content of the flow cookie.
type oidcFlow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

func (s *Server) oidcCookieName() string {
	if s.cfg.CookieSecure {
		return oidcFlowCookieSecure
	}
	return oidcFlowCookie
}

// oidcSign MACs the flow payload with the session key, domain-separated from
// the session cookie signature so one can never be replayed as the other.
func (s *Server) oidcSign(payload string) string {
	mac := hmac.New(sha256.New, []byte(s.cfg.SessionKey))
	mac.Write([]byte("oidc-flow\x00" + payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) setOIDCCookie(w http.ResponseWriter, value string, maxAge int) {
	//nolint:gosec // HttpOnly and SameSite are set; Secure follows cookie_secure
	http.SetCookie(w, &http.Cookie{
		Name:     s.oidcCookieName(),
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		// Lax: the provider sends the browser back with a top-level GET, which
		// Lax still carries.
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

// readOIDCFlow returns the flow from a valid, unexpired cookie and clears it:
// a flow is usable once.
func (s *Server) readOIDCFlow(w http.ResponseWriter, r *http.Request) (*oidcFlow, bool) {
	c, err := r.Cookie(s.oidcCookieName())
	if err != nil {
		return nil, false
	}
	s.setOIDCCookie(w, "", -1)
	payload, sig, ok := strings.Cut(c.Value, ".")
	if !ok || subtle.ConstantTimeCompare([]byte(sig), []byte(s.oidcSign(payload))) != 1 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	var f oidcFlow
	if err := json.Unmarshal(raw, &f); err != nil || time.Now().Unix() > f.Expires {
		return nil, false
	}
	return &f, true
}

// handleOIDCStart sends the browser to the provider.
func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.NotFound(w, r)
		return
	}
	if !s.loginLimiter.allow(s.clientIP(r)) {
		redirectMsg(w, r, "/login", "err", "Too many attempts, try again later")
		return
	}
	f := oidcFlow{Expires: time.Now().Add(oidcFlowTTL).Unix()}
	for _, p := range []*string{&f.State, &f.Nonce, &f.Verifier} {
		v, err := auth.RandomToken(32)
		if err != nil {
			s.serverError(w, err)
			return
		}
		*p = v
	}
	target, err := s.oidc.AuthURL(r.Context(), f.State, f.Nonce, f.Verifier)
	if err != nil {
		log.Printf("oidc: %v", err)
		redirectMsg(w, r, "/login", "err", "Single sign-on is unavailable")
		return
	}
	raw, err := json.Marshal(f)
	if err != nil {
		s.serverError(w, err)
		return
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	s.setOIDCCookie(w, payload+"."+s.oidcSign(payload), int(oidcFlowTTL.Seconds()))
	http.Redirect(w, r, target, http.StatusFound)
}

// handleOIDCCallback completes the flow and issues a session.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		http.NotFound(w, r)
		return
	}
	fail := func(msg string) {
		redirectMsg(w, r, "/login", "err", msg)
	}
	flow, ok := s.readOIDCFlow(w, r)
	q := r.URL.Query()
	if !ok || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(flow.State)) != 1 {
		fail("Sign-in expired, please try again")
		return
	}
	if q.Get("error") != "" {
		// The provider's own error text is not shown: it is attacker-reachable
		// through a crafted link and adds nothing a user can act on.
		log.Printf("oidc: provider returned error %q", q.Get("error"))
		fail("Sign-in was cancelled or refused")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), oidcExchangeTimeout)
	defer cancel()
	id, err := s.oidc.Exchange(ctx, q.Get("code"), flow.Nonce, flow.Verifier)
	if err != nil {
		log.Printf("oidc: %v", err)
		if errors.Is(err, oidc.ErrDenied) {
			fail("You are not allowed to sign in")
			return
		}
		fail("Authentication error")
		return
	}
	// The local admin is a separate, password-only account: an SSO user of the
	// same name must not share its machines.
	if s.cfg.LocalAdmin.Enabled() && id.UID == s.cfg.LocalAdmin.Username {
		log.Printf("oidc: refused %q, the local admin username", id.UID)
		fail("You are not allowed to sign in")
		return
	}
	// The login comes from a claim (preferred_username by default) that some
	// providers let users edit: on its own it would let anyone sign in as
	// anyone, administrators included. The first sign-in of a login binds it
	// to the provider's subject, which is never reassigned; a mismatch later is
	// refused until an administrator runs `wgroster -oidc-unbind <login>`.
	switch err := s.store.BindOIDCIdentity(ldap.FoldLogin(id.UID), id.Issuer, id.Subject, time.Now()); {
	case err == nil:
	case errors.Is(err, store.ErrOIDCLoginBound), errors.Is(err, store.ErrOIDCSubjectBound):
		log.Printf("oidc: refused %q (subject %q): %v", id.UID, id.Subject, err)
		if aerr := s.store.AddAudit("system", "oidc.identity_refused", id.UID); aerr != nil {
			log.Printf("audit oidc.identity_refused %q: %v", id.UID, aerr)
		}
		fail("This account does not match the one this login was first used with — ask an administrator")
		return
	default:
		log.Printf("oidc: bind identity %q: %v", id.UID, err)
		fail("Authentication error")
		return
	}

	admin := id.Admin
	if !id.AdminFromClaims && s.auth.AdminCheckEnabled() {
		admin, err = s.auth.IsAdmin(id.UID)
		if err != nil {
			log.Printf("oidc: admin lookup for %q: %v", id.UID, err)
			fail("Authentication error")
			return
		}
	}

	// The avatar: the directory's photo when it has one, else the picture the
	// provider names in the token. A source that cannot be read this time
	// leaves the cached photo as it is, rather than erase a good one.
	name := id.Name
	var photo []byte
	fromSSO, known := false, true
	if s.auth.ProfileLookupEnabled() {
		dn, dp, err := s.auth.LookupProfile(id.UID)
		if err != nil {
			log.Printf("oidc: profile lookup for %q: %v", id.UID, err)
			known = false
		} else {
			photo = dp
			if name == "" {
				name = dn
			}
		}
	}
	if photo == nil && id.Picture != "" {
		if p, err := s.fetchPicture(ctx, id.Picture); err != nil {
			log.Printf("oidc: picture of %q: %v", id.UID, err)
			known = false
		} else {
			photo, fromSSO, known = p, true, true
		}
	}
	switch {
	case !known:
		s.saveProfile(id.UID, name, s.store.UpsertProfileName(id.UID, name))
	case fromSSO:
		s.saveProfile(id.UID, name, s.store.UpsertSSOProfile(id.UID, name, photo, imageType(photo)))
	default:
		s.cacheProfile(id.UID, name, photo)
	}

	if _, err := s.sess.IssueSSO(w, id.UID, name, admin); err != nil {
		s.serverError(w, err)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
