package oidc

import (
	"errors"
	"slices"
	"testing"

	"github.com/wgroster/wgroster/internal/config"
)

func client(edit func(*config.OIDC)) *Client {
	cfg := config.OIDC{UsernameClaim: "preferred_username", NameClaim: "name", GroupsClaim: "groups"}
	if edit != nil {
		edit(&cfg)
	}
	return New(cfg)
}

func TestIdentity(t *testing.T) {
	c := client(func(o *config.OIDC) { o.AdminGroups = []string{"admins"} })
	id, err := c.identity(map[string]any{
		"preferred_username": " alice ", "name": "Alice", "groups": []any{"staff", "admins", 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	if id.UID != "alice" || id.Name != "Alice" || !slices.Equal(id.Groups, []string{"staff", "admins"}) ||
		!id.Admin || !id.AdminFromClaims {
		t.Errorf("identity = %+v", id)
	}

	// A single group given as a string; a name with a control char is dropped.
	id, err = c.identity(map[string]any{"preferred_username": "bob", "name": "Bob\n[Peer]", "groups": "staff"})
	if err != nil || id.Admin || id.Name != "" || !slices.Equal(id.Groups, []string{"staff"}) {
		t.Errorf("identity = %+v, %v", id, err)
	}

	// Without admin_groups the claims do not decide admin.
	if id, _ := client(nil).identity(map[string]any{"preferred_username": "bob"}); id.AdminFromClaims {
		t.Error("AdminFromClaims without admin_groups")
	}
}

func TestIdentityDenied(t *testing.T) {
	allowed := client(func(o *config.OIDC) { o.AllowedGroups = []string{"vpn"} })
	for name, tc := range map[string]struct {
		c      *Client
		claims map[string]any
	}{
		"missing":     {client(nil), map[string]any{}},
		"not string":  {client(nil), map[string]any{"preferred_username": 42}},
		"space":       {client(nil), map[string]any{"preferred_username": "a b"}},
		"slash":       {client(nil), map[string]any{"preferred_username": "a/b"}},
		"control":     {client(nil), map[string]any{"preferred_username": "a\x00"}},
		"not allowed": {allowed, map[string]any{"preferred_username": "a", "groups": []any{"staff"}}},
		"no groups":   {allowed, map[string]any{"preferred_username": "a"}},
	} {
		if _, err := tc.c.identity(tc.claims); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: err = %v, want ErrDenied", name, err)
		}
	}
}
