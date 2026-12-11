package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// write puts a YAML document in a temp file and returns its path.
func write(t *testing.T, yaml string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// minimal is a configuration that loads cleanly: one auth source and a strong
// session key. Tests append or override fields on top of it.
const minimal = `
session_key: "0123456789abcdef0123456789abcdef"
local_admin:
  username: admin
  password_hash: "$2a$10$abcdefghijklmnopqrstuv"
`

func load(t *testing.T, yaml string) (*Config, error) {
	t.Helper()
	// A key in the environment would override what the document declares.
	t.Setenv("WG_SESSION_KEY", "")
	t.Setenv("WG_PSK_KEY", "")
	t.Setenv("WG_PSK_KEY_PREVIOUS", "")
	return Load(write(t, yaml))
}

func TestLoadDefaults(t *testing.T) {
	c, err := load(t, minimal)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Listen != ":8080" || len(c.VPNCIDR) != 1 || c.VPNCIDR[0] != "10.0.0.0/16" {
		t.Errorf("defaults not applied: listen %q, vpn_cidr %q", c.Listen, c.VPNCIDR)
	}
	if c.LDAP.MemberAttr != "memberUid" || c.LDAP.PhotoAttr != "jpegPhoto" {
		t.Errorf("LDAP defaults not applied: %+v", c.LDAP)
	}
	if c.SessionTTL != 12*time.Hour || c.SessionMaxLifetime != 7*24*time.Hour {
		t.Errorf("session defaults = %s / %s", c.SessionTTL, c.SessionMaxLifetime)
	}
	if c.MaxPendingPerUser != 5 {
		t.Errorf("max_pending_per_user default = %d, want 5", c.MaxPendingPerUser)
	}
}

// vpn_cidr accepts a single string (the historical form) or a list.
func TestLoadVPNCIDR(t *testing.T) {
	for yaml, want := range map[string][]string{
		"vpn_cidr: \"10.1.0.0/16\"\n":                    {"10.1.0.0/16"},
		"vpn_cidr: [\"10.1.0.0/16\", \"10.2.0.0/24\"]\n": {"10.1.0.0/16", "10.2.0.0/24"},
		"vpn_cidr:\n  - 10.1.0.0/16\n  - fd00::/64\n":    {"10.1.0.0/16", "fd00::/64"},
	} {
		c, err := load(t, minimal+yaml)
		if err != nil {
			t.Fatalf("Load(%q): %v", yaml, err)
		}
		if !slices.Equal(c.VPNCIDR, want) {
			t.Errorf("%q: got %v, want %v", yaml, c.VPNCIDR, want)
		}
	}
}

// The pending cap is on by default, but an operator must still be able to set
// another value or lift it with an explicit 0 (not mistaken for "unset").
func TestLoadMaxPendingPerUser(t *testing.T) {
	for yaml, want := range map[string]int{
		"max_pending_per_user: 0\n":  0,
		"max_pending_per_user: 12\n": 12,
	} {
		c, err := load(t, minimal+yaml)
		if err != nil {
			t.Fatalf("Load(%q): %v", yaml, err)
		}
		if c.MaxPendingPerUser != want {
			t.Errorf("%q: got %d, want %d", yaml, c.MaxPendingPerUser, want)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string // substring of the expected error
	}{
		{
			// A short key would let an attacker brute-force session signatures.
			name: "short session key",
			yaml: "session_key: short\nlocal_admin:\n  username: admin\n  password: x\n",
			want: "session_key is too short",
		},
		{
			name: "no auth source",
			yaml: `session_key: "0123456789abcdef0123456789abcdef"` + "\n",
			want: "no authentication configured",
		},
		{
			name: "local admin without password",
			yaml: "session_key: \"0123456789abcdef0123456789abcdef\"\nlocal_admin:\n  username: admin\n",
			want: "no password or password_hash",
		},
		{
			name: "empty vpn_cidr",
			yaml: minimal + "vpn_cidr: \"\"\n",
			want: "vpn_cidr is required",
		},
		{
			name: "empty vpn_cidr list",
			yaml: minimal + "vpn_cidr: []\n",
			want: "vpn_cidr is required",
		},
		{
			name: "empty vpn_cidr entry",
			yaml: minimal + "vpn_cidr: [\"10.0.0.0/16\", \"\"]\n",
			want: "vpn_cidr entries must not be empty",
		},
		{
			name: "vpn_cidr mapping",
			yaml: minimal + "vpn_cidr:\n  a: 10.0.0.0/16\n",
			want: "expected a CIDR string or a list of CIDRs",
		},
		{
			name: "unparseable session_ttl",
			yaml: minimal + "session_ttl: 7d\n",
			want: "invalid session_ttl",
		},
		{
			name: "negative session_ttl",
			yaml: minimal + "session_ttl: -1h\n",
			want: "session_ttl must be positive",
		},
		{
			// The absolute cap must not undercut the sliding lifetime.
			name: "max lifetime below ttl",
			yaml: minimal + "session_ttl: 48h\nsession_max_lifetime: 12h\n",
			want: "must be >= session_ttl",
		},
		{
			name: "self enroll without endpoint",
			yaml: minimal + "self_enroll: true\n",
			want: "self_enroll requires self_enroll_endpoint",
		},
		{
			name: "negative audit retention",
			yaml: minimal + "audit_retention_days: -1\n",
			want: "audit_retention_days must not be negative",
		},
		{
			name: "negative pending cap",
			yaml: minimal + "max_pending_per_user: -1\n",
			want: "max_pending_per_user must not be negative",
		},
		{
			name: "negative pending expiry",
			yaml: minimal + "pending_expiry_days: -3\n",
			want: "pending_expiry_days must not be negative",
		},
		{
			name: "malformed yaml",
			yaml: "session_key: [unterminated\n",
			want: "parse config",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(t, tc.yaml)
			if err == nil {
				t.Fatalf("expected an error mentioning %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	t.Setenv("WG_SESSION_KEY", "")
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}

func TestSessionKeyEnvOverridesAndEphemeralFallback(t *testing.T) {
	// The environment wins over the document.
	t.Setenv("WG_SESSION_KEY", "fedcba9876543210fedcba9876543210")
	c, err := Load(write(t, minimal))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.SessionKey != "fedcba9876543210fedcba9876543210" {
		t.Errorf("session key = %q, want the environment value", c.SessionKey)
	}

	// With no key at all one is generated rather than left empty.
	t.Setenv("WG_SESSION_KEY", "")
	c, err = Load(write(t, "local_admin:\n  username: admin\n  password: x\n"))
	if err != nil {
		t.Fatalf("Load without a key: %v", err)
	}
	if len(c.SessionKey) < minSessionKeyLen {
		t.Errorf("generated session key is %d bytes, want >= %d", len(c.SessionKey), minSessionKeyLen)
	}
}

func TestLDAPConfigured(t *testing.T) {
	cases := []struct {
		ldap LDAP
		want bool
	}{
		{LDAP{}, false},
		{LDAP{URL: "ldap://x"}, false},
		{LDAP{BindDNPattern: "uid=%s,dc=x"}, false},
		{LDAP{URL: "ldap://x", BindDNPattern: "uid=%s,dc=x"}, true},
	}
	for _, tc := range cases {
		if got := tc.ldap.Configured(); got != tc.want {
			t.Errorf("Configured(%+v) = %v, want %v", tc.ldap, got, tc.want)
		}
	}
}

func TestLDAPOnlyIsEnoughAuth(t *testing.T) {
	c, err := load(t, `
session_key: "0123456789abcdef0123456789abcdef"
ldap:
  url: ldaps://ldap.example.com
  bind_dn_pattern: "uid=%s,ou=people,dc=example,dc=com"
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.LDAP.Configured() || c.LocalAdmin.Enabled() {
		t.Errorf("expected LDAP-only auth, got %+v / %+v", c.LDAP, c.LocalAdmin)
	}
}

func TestOrphanCheckDefaults(t *testing.T) {
	c, err := load(t, minimal)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OrphanAction != OrphanFlag {
		t.Errorf("orphan_action = %q, want %q by default", c.OrphanAction, OrphanFlag)
	}
	// Off unless a grace period is set: the check must never start on its own.
	if c.OrphanCheckEnabled() {
		t.Error("the offboarding check is enabled without orphan_grace_days")
	}
}

func TestOrphanCheckRequiresLDAP(t *testing.T) {
	// The check asks the directory whether a uid still exists, so local_admin
	// alone cannot answer it. Fail loudly rather than never run.
	_, err := load(t, minimal+"\norphan_grace_days: 7\n")
	if err == nil || !strings.Contains(err.Error(), "requires LDAP") {
		t.Fatalf("err = %v, want it to say LDAP is required", err)
	}
}

func TestOrphanCheckEnabledWithLDAP(t *testing.T) {
	c, err := load(t, minimal+`
orphan_grace_days: 7
orphan_action: disable
ldap:
  url: "ldap://ldap.example.com:389"
  bind_dn_pattern: "uid=%s,ou=people,dc=example,dc=com"
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.OrphanCheckEnabled() || c.OrphanAction != OrphanDisable {
		t.Errorf("enabled %v, action %q", c.OrphanCheckEnabled(), c.OrphanAction)
	}
}

func TestOrphanActionRejectsUnknownValue(t *testing.T) {
	_, err := load(t, minimal+"\norphan_action: delete\n")
	if err == nil || !strings.Contains(err.Error(), "invalid orphan_action") {
		t.Fatalf("err = %v, want an invalid orphan_action error", err)
	}
}

func TestOrphanGraceDaysRejectsNegative(t *testing.T) {
	_, err := load(t, minimal+"\norphan_grace_days: -1\n")
	if err == nil || !strings.Contains(err.Error(), "orphan_grace_days") {
		t.Fatalf("err = %v, want an orphan_grace_days error", err)
	}
}

func TestPSKKey(t *testing.T) {
	hexKey := strings.Repeat("ab", 32)
	c, err := load(t, minimal)
	if err != nil || c.PSKKeyBytes != nil || c.RequirePSK {
		t.Fatalf("no psk_key: keys %v, require %v, err %v — want preshared keys off", c.PSKKeyBytes != nil, c.RequirePSK, err)
	}

	c, err = load(t, minimal+"psk_key: \""+hexKey+"\"\nrequire_psk: true\n")
	if err != nil || len(c.PSKKeyBytes) != 32 || !c.RequirePSK {
		t.Fatalf("hex psk_key: %v", err)
	}

	// The environment wins over the file, so the key can stay out of it.
	t.Setenv("WG_SESSION_KEY", "")
	t.Setenv("WG_PSK_KEY", "q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=")
	c, err = Load(write(t, minimal+"psk_key: \""+hexKey+"\"\n"))
	if err != nil || c.PSKKeyBytes[0] != 0xab {
		t.Fatalf("WG_PSK_KEY: %v", err)
	}

	t.Setenv("WG_PSK_KEY", "")
	c, err = load(t, minimal+"psk_key: \""+hexKey+"\"\npsk_key_previous: \""+strings.Repeat("cd", 32)+"\"\n")
	if err != nil || len(c.PSKKeyPreviousBytes) != 32 || c.PSKKeyPreviousBytes[0] != 0xcd {
		t.Fatalf("psk_key_previous: %v", err)
	}

	for name, doc := range map[string]string{
		"short key":            minimal + "psk_key: \"abcd\"\n",
		"require without key":  minimal + "require_psk: true\n",
		"previous without key": minimal + "psk_key_previous: \"" + hexKey + "\"\n",
		"short previous":       minimal + "psk_key: \"" + hexKey + "\"\npsk_key_previous: \"abcd\"\n",
	} {
		if _, err := load(t, doc); err == nil {
			t.Errorf("%s: loaded, want an error", name)
		}
	}
}

func TestLoadOIDC(t *testing.T) {
	t.Setenv("WG_OIDC_CLIENT_SECRET", "")
	c, err := load(t, `
session_key: "0123456789abcdef0123456789abcdef"
base_url: "https://wg.example.com/"
oidc:
  issuer: "https://sso.example.com/realms/corp"
  client_id: wgroster
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	o := c.OIDC
	if !o.Enabled() || o.RedirectURL != "https://wg.example.com/oidc/callback" ||
		!slices.Equal(o.Scopes, []string{"profile", "email"}) || o.UsernameClaim != "preferred_username" ||
		o.NameClaim != "name" || o.GroupsClaim != "groups" || o.ButtonLabel != "Sign in with SSO" {
		t.Errorf("OIDC defaults not applied: %+v", o)
	}

	t.Setenv("WG_OIDC_CLIENT_SECRET", "from-env")
	c, err = load(t, minimal+`
oidc:
  issuer: "https://sso.example.com"
  client_id: wgroster
  client_secret: from-file
  redirect_url: "https://other.example.com/cb"
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.OIDC.ClientSecret != "from-env" || c.OIDC.RedirectURL != "https://other.example.com/cb" {
		t.Errorf("got secret %q, redirect %q", c.OIDC.ClientSecret, c.OIDC.RedirectURL)
	}
}

func TestLoadOIDCInvalid(t *testing.T) {
	t.Setenv("WG_OIDC_CLIENT_SECRET", "")
	for name, tc := range map[string]struct{ yaml, want string }{
		"no client id": {minimal + `base_url: "https://x"
oidc: {issuer: "https://sso"}`, "client_id"},
		"no base url": {minimal + `oidc: {issuer: "https://sso", client_id: c}`, "base_url"},
		"bad issuer": {minimal + `base_url: "https://x"
oidc: {issuer: "sso.example.com", client_id: c}`, "http(s) URL"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, tc.yaml); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestLoadLDAPPasswordLogin(t *testing.T) {
	t.Setenv("WG_OIDC_CLIENT_SECRET", "")
	const ldapBlock = `
ldap:
  url: "ldaps://ldap.example.com"
  bind_dn_pattern: "uid=%s,ou=people,dc=example,dc=com"
`
	c, err := load(t, minimal+ldapBlock)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.LDAP.PasswordLoginEnabled() {
		t.Error("password login should default to on")
	}

	_, err = load(t, minimal+ldapBlock+"  password_login: false\n")
	if err == nil || !strings.Contains(err.Error(), "needs oidc") {
		t.Errorf("err = %v, want password_login: false to require oidc", err)
	}

	c, err = load(t, minimal+ldapBlock+`  password_login: false
base_url: "https://x"
oidc: {issuer: "https://sso", client_id: c}
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.LDAP.PasswordLoginEnabled() || !c.LDAP.Configured() {
		t.Errorf("want LDAP configured for lookups with password login off: %+v", c.LDAP)
	}
}
