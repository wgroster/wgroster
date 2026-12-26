// Package oidc signs users in through an OpenID Connect provider with the
// authorization code flow (PKCE, state and nonce), and maps the verified ID
// token claims to a portal identity.
package oidc

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/wgroster/wgroster/internal/config"
)

// maxUIDLen bounds the login taken from a claim; it ends up in URLs, the
// database and config comments.
const maxUIDLen = 128

// ErrDenied is returned when the token is valid but the user may not sign in
// (missing username claim, not in allowed_groups).
var ErrDenied = errors.New("oidc: sign-in denied")

// Identity is who the provider says the user is.
type Identity struct {
	UID    string
	Name   string
	Groups []string
	// Issuer and Subject identify the account at the provider for good: the
	// subject is never reassigned, unlike the claim UID is read from.
	Issuer  string
	Subject string
	// Picture is the avatar URL of the standard "picture" claim, when the
	// provider sends one. The caller decides whether to download it.
	Picture string
	// Admin is true when an admin group matched. AdminFromClaims tells whether
	// the claims decided at all (admin_groups set).
	Admin           bool
	AdminFromClaims bool
}

// Client talks to one provider. Discovery happens lazily on first use and is
// retried after a failure, so a provider outage never blocks startup.
type Client struct {
	cfg  config.OIDC
	http *http.Client

	mu       sync.Mutex
	oauth    *oauth2.Config
	verifier *gooidc.IDTokenVerifier
}

// New returns a Client for cfg.
func New(cfg config.OIDC) *Client {
	return &Client{cfg: cfg, http: &http.Client{Timeout: 10 * time.Second}}
}

// ButtonLabel is the sign-in button text.
func (c *Client) ButtonLabel() string { return c.cfg.ButtonLabel }

func (c *Client) ctx(ctx context.Context) context.Context {
	return gooidc.ClientContext(ctx, c.http)
}

// setup runs provider discovery once it succeeds.
func (c *Client) setup(ctx context.Context) (*oauth2.Config, *gooidc.IDTokenVerifier, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.oauth != nil {
		return c.oauth, c.verifier, nil
	}
	p, err := gooidc.NewProvider(c.ctx(ctx), c.cfg.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc discovery: %w", err)
	}
	c.oauth = &oauth2.Config{
		ClientID:     c.cfg.ClientID,
		ClientSecret: c.cfg.ClientSecret,
		RedirectURL:  c.cfg.RedirectURL,
		Endpoint:     p.Endpoint(),
		Scopes:       append([]string{gooidc.ScopeOpenID}, c.cfg.Scopes...),
	}
	c.verifier = p.Verifier(&gooidc.Config{ClientID: c.cfg.ClientID})
	return c.oauth, c.verifier, nil
}

// AuthURL returns the provider URL to send the browser to. state, nonce and
// the PKCE verifier must be kept (bound to this browser) for Exchange.
func (c *Client) AuthURL(ctx context.Context, state, nonce, pkceVerifier string) (string, error) {
	oc, _, err := c.setup(ctx)
	if err != nil {
		return "", err
	}
	return oc.AuthCodeURL(state, gooidc.Nonce(nonce), oauth2.S256ChallengeOption(pkceVerifier)), nil
}

// Exchange trades the authorization code for tokens, verifies the ID token
// (signature, issuer, audience, expiry, nonce) and maps its claims.
func (c *Client) Exchange(ctx context.Context, code, nonce, pkceVerifier string) (*Identity, error) {
	oc, verifier, err := c.setup(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := oc.Exchange(c.ctx(ctx), code, oauth2.VerifierOption(pkceVerifier))
	if err != nil {
		return nil, fmt.Errorf("oidc code exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, errors.New("oidc: no id_token in token response")
	}
	idt, err := verifier.Verify(c.ctx(ctx), raw)
	if err != nil {
		return nil, fmt.Errorf("oidc: verify id_token: %w", err)
	}
	if idt.Nonce != nonce {
		return nil, errors.New("oidc: nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, fmt.Errorf("oidc: decode claims: %w", err)
	}
	id, err := c.identity(claims)
	if err != nil {
		return nil, err
	}
	if idt.Subject == "" {
		return nil, fmt.Errorf("%w: id_token has no subject", ErrDenied)
	}
	id.Issuer, id.Subject = idt.Issuer, idt.Subject
	return id, nil
}

// identity maps verified claims to an Identity, enforcing allowed_groups.
func (c *Client) identity(claims map[string]any) (*Identity, error) {
	uid, _ := claims[c.cfg.UsernameClaim].(string)
	uid = strings.TrimSpace(uid)
	if uid == "" || len(uid) > maxUIDLen || !cleanUID(uid) {
		return nil, fmt.Errorf("%w: claim %q is missing or not a usable login", ErrDenied, c.cfg.UsernameClaim)
	}
	name, _ := claims[c.cfg.NameClaim].(string)
	name = strings.TrimSpace(name)
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		name = ""
	}
	if _, present := claims[c.cfg.GroupsClaim]; !present && (len(c.cfg.AllowedGroups) > 0 || len(c.cfg.AdminGroups) > 0) {
		// Without this, a provider that sends groups only on request (a
		// "groups" scope) refuses everyone with nothing in the log to say why.
		log.Printf("oidc: the id_token of %q has no %q claim, so allowed_groups/admin_groups cannot match; "+
			"does the provider need a groups scope in oidc.scopes?", uid, c.cfg.GroupsClaim)
	}
	id := &Identity{UID: uid, Name: name, Groups: stringList(claims[c.cfg.GroupsClaim])}
	if pic, _ := claims["picture"].(string); strings.HasPrefix(pic, "https://") || strings.HasPrefix(pic, "http://") {
		id.Picture = pic
	}
	if len(c.cfg.AllowedGroups) > 0 && !intersects(id.Groups, c.cfg.AllowedGroups) {
		return nil, fmt.Errorf("%w: %q is not in allowed_groups", ErrDenied, uid)
	}
	if len(c.cfg.AdminGroups) > 0 {
		id.AdminFromClaims = true
		id.Admin = intersects(id.Groups, c.cfg.AdminGroups)
	}
	return id, nil
}

// cleanUID rejects logins that would be unsafe as an owner key: control
// characters (wg config comments), whitespace and path separators (the
// /avatar/{uid} route).
func cleanUID(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r) || r == '/' || r == '\\'
	}) < 0
}

// stringList accepts a claim given as a JSON array of strings or a single
// string (some providers flatten one-element lists).
func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func intersects(have, want []string) bool {
	for _, g := range have {
		if slices.Contains(want, g) {
			return true
		}
	}
	return false
}
