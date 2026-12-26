// Package config loads the application configuration from a YAML file.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/wgroster/wgroster/internal/psk"
)

// defaultMaxPendingPerUser applies when max_pending_per_user is not set.
const defaultMaxPendingPerUser = 5

// minSessionKeyLen is the minimum accepted length (in bytes) for an
// operator-supplied session_key. Sessions are HMAC-signed with it.
const minSessionKeyLen = 32

// CIDRList is a list of CIDRs that may be written in YAML either as a single
// string or as a sequence of strings.
type CIDRList []string

// UnmarshalYAML accepts a scalar ("10.0.0.0/16") or a sequence of scalars.
func (l *CIDRList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		var s string
		if err := value.Decode(&s); err != nil {
			return err
		}
		if s == "" {
			*l = nil
		} else {
			*l = CIDRList{s}
		}
		return nil
	case yaml.SequenceNode:
		var s []string
		if err := value.Decode(&s); err != nil {
			return err
		}
		*l = s
		return nil
	default:
		return fmt.Errorf("line %d: expected a CIDR string or a list of CIDRs", value.Line)
	}
}

// Config holds the full application configuration.
type Config struct {
	// Listen is the HTTP listen address, e.g. ":8080".
	Listen string `yaml:"listen"`
	// BaseURL is the externally reachable base URL, used in docs shown to users.
	BaseURL string `yaml:"base_url"`
	// SessionKey signs the session cookies. Keep it secret and stable.
	SessionKey string `yaml:"session_key"`
	// CookieSecure sets the Secure flag on cookies (enable behind HTTPS).
	CookieSecure bool `yaml:"cookie_secure"`
	// SessionTTLRaw is the sliding session lifetime, e.g. "12h", "30m", "7d" is
	// not valid (use "168h"). Parsed into SessionTTL. Default 12h.
	SessionTTLRaw string `yaml:"session_ttl"`
	// SessionTTL is the parsed session lifetime (sliding: extended on activity).
	SessionTTL time.Duration `yaml:"-"`
	// SessionMaxLifetimeRaw is the absolute lifetime cap: a session is rejected
	// once it is older than this, regardless of sliding refreshes. Must be >=
	// session_ttl. Parsed into SessionMaxLifetime. Default 168h (7 days).
	SessionMaxLifetimeRaw string `yaml:"session_max_lifetime"`
	// SessionMaxLifetime is the parsed absolute session lifetime cap.
	SessionMaxLifetime time.Duration `yaml:"-"`
	// Database is the path to the SQLite file.
	Database string `yaml:"database"`
	// VPNCIDR is the global client address pool, e.g. "10.0.0.0/16". It may
	// also be a list of non-overlapping ranges, allocated in order.
	VPNCIDR CIDRList `yaml:"vpn_cidr"`
	// MetricsToken, when set, lets Prometheus scrape /metrics with a matching
	// bearer token. /metrics is never public: without a token only an
	// authenticated admin session may read it.
	MetricsToken string `yaml:"metrics_token"`
	// AlertWebhookURL, when set, receives a JSON POST when an endpoint goes
	// stale or a drift (missing/unexpected/mismatch) appears or clears.
	AlertWebhookURL string `yaml:"alert_webhook_url"`
	// GeoIPCityDB / GeoIPASNDB are optional paths to local MaxMind GeoLite2
	// databases (City and ASN). When set, the peer drawer shows country/city/ASN
	// of the remote IP — looked up locally, no external call.
	GeoIPCityDB string `yaml:"geoip_db"`
	GeoIPASNDB  string `yaml:"geoip_asn_db"`
	// TrustedProxy enables reading the client IP from X-Forwarded-For. Enable
	// ONLY when the portal is behind a reverse proxy that sets/overwrites that
	// header, otherwise clients could spoof their IP.
	TrustedProxy bool `yaml:"trusted_proxy"`
	// LDAP holds the directory configuration.
	LDAP LDAP `yaml:"ldap"`
	// LocalAdmin is an optional built-in administrator account, useful for
	// bootstrap and testing without an LDAP server. Disabled when empty.
	LocalAdmin LocalAdmin `yaml:"local_admin"`
	// OIDC is an optional OpenID Connect single sign-on provider, offered next
	// to the password form. Disabled when issuer is empty.
	OIDC OIDC `yaml:"oidc"`

	// SelfEnroll lets a logged-in user register a device that reserves an IP
	// immediately (so a complete config/QR is built client-side on the spot);
	// the machine stays pending until an admin approves it. Off by default.
	SelfEnroll bool `yaml:"self_enroll"`
	// SelfEnrollEndpoint is the endpoint name used to build self-enrolled
	// configs (required when self_enroll is on).
	SelfEnrollEndpoint string `yaml:"self_enroll_endpoint"`
	// MaxPendingPerUser caps pending machines per user. Default 5; an explicit
	// 0 lifts the cap. Without one, any directory account can fill the review
	// queue, and with self_enroll on, drain the address pool.
	MaxPendingPerUser int `yaml:"max_pending_per_user"`
	// PendingExpiryDays auto-deletes pending machines older than N days,
	// freeing their reserved IP (0 = never).
	PendingExpiryDays int `yaml:"pending_expiry_days"`
	// AuditRetentionDays prunes audit entries older than N days (0 = keep
	// forever). The audit log is append-only, so without this it grows unbounded.
	AuditRetentionDays int `yaml:"audit_retention_days"`

	// OrphanGraceDays enables the directory offboarding check: an owner whose
	// account the directory no longer knows is flagged once it has been absent
	// for N consecutive daily checks (0 = check disabled). Requires LDAP.
	OrphanGraceDays int `yaml:"orphan_grace_days"`
	// OrphanAction is what happens when the grace period expires: "flag" (the
	// default) only records and reports it, "disable" also disables the owner's
	// active machines, which drops them from the expected peer list on every
	// concentrator. Their address and endpoint links are kept, so enabling them
	// again is one click either way.
	OrphanAction string `yaml:"orphan_action"`

	// DormantDays enables the dormancy check: a machine whose last handshake is
	// older than N days (or that never connected at all, counted from its
	// approval) is reported (0 = check disabled). Unlike the offboarding check
	// it needs no directory — the evidence is the concentrators' own reports.
	DormantDays int `yaml:"dormant_days"`
	// DormantAction is what happens to a dormant machine: "flag" (the default)
	// only records and reports it, "disable" also takes it out of service, which
	// drops it from the expected peer list on every concentrator.
	DormantAction string `yaml:"dormant_action"`

	// PSKKey encrypts the WireGuard preshared keys stored in the database (32
	// bytes, hex or base64). It belongs in the configuration or the WG_PSK_KEY
	// environment variable, never next to the database: a stolen database or
	// backup alone must not yield the keys. Unset: no preshared key is
	// generated, and links keep working without one.
	PSKKey string `yaml:"psk_key"`
	// PSKKeyBytes is the decoded PSKKey (nil when unset).
	PSKKeyBytes []byte `yaml:"-"`
	// PSKKeyPrevious rotates psk_key: set psk_key to the new key and this to
	// the old one (or WG_PSK_KEY_PREVIOUS), start once, and the stored keys
	// are re-encrypted with the new one. Remove it afterwards.
	PSKKeyPrevious string `yaml:"psk_key_previous"`
	// PSKKeyPreviousBytes is the decoded PSKKeyPrevious (nil when unset).
	PSKKeyPreviousBytes []byte `yaml:"-"`
	// RequirePSK refuses to produce a machine config or an expected peer
	// without a preshared key. Turn it on once every link has been migrated.
	RequirePSK bool `yaml:"require_psk"`
}

// Orphan action values for OrphanAction.
const (
	// OrphanFlag reports an offboarded owner without touching their machines.
	OrphanFlag = "flag"
	// OrphanDisable additionally takes their active machines out of service.
	OrphanDisable = "disable"
)

// Dormancy action values for DormantAction. They mirror the orphan ones: the
// two checks answer different questions ("is the owner gone?" versus "is the
// device gone?") but offer the same choice of what to do about it.
const (
	// DormantFlag reports a dormant machine without taking it out of service.
	DormantFlag = OrphanFlag
	// DormantDisable additionally disables it.
	DormantDisable = OrphanDisable
)

// OrphanCheckEnabled reports whether the directory offboarding check should run.
func (c *Config) OrphanCheckEnabled() bool {
	return c.OrphanGraceDays > 0 && c.LDAP.Configured()
}

// DormantCheckEnabled reports whether the dormancy check should run.
func (c *Config) DormantCheckEnabled() bool { return c.DormantDays > 0 }

// LocalAdmin is a built-in administrator account checked before LDAP.
type LocalAdmin struct {
	// Username enables the account when non-empty.
	Username string `yaml:"username"`
	// PasswordHash is a bcrypt hash (recommended). Generate it with
	// "wgroster -hash-password".
	PasswordHash string `yaml:"password_hash"`
	// Password is a clear-text password (development convenience only). Ignored
	// when PasswordHash is set.
	Password string `yaml:"password"`
}

// Enabled reports whether the local admin account is configured.
func (l LocalAdmin) Enabled() bool { return l.Username != "" }

// OIDC holds the OpenID Connect single sign-on settings.
type OIDC struct {
	// Issuer is the provider's issuer URL (discovery is read from
	// Issuer + "/.well-known/openid-configuration"). Empty disables OIDC.
	Issuer string `yaml:"issuer"`
	// ClientID / ClientSecret are the portal's client credentials at the
	// provider. The secret may come from WG_OIDC_CLIENT_SECRET instead.
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	// RedirectURL is the callback registered at the provider. Default:
	// base_url + "/oidc/callback".
	RedirectURL string `yaml:"redirect_url"`
	// Scopes requested in addition to "openid". Default: profile, email.
	Scopes []string `yaml:"scopes"`
	// UsernameClaim is the ID token claim used as the user's login, the key
	// machines are owned by (default "preferred_username"). When LDAP is also
	// configured it must hold the same value as the directory login, or one
	// person becomes two owners. It must not be editable by users at the
	// provider: the first SSO sign-in of a login binds it to the provider's
	// subject, but until then whoever presents the login gets it.
	UsernameClaim string `yaml:"username_claim"`
	// NameClaim holds the display name (default "name").
	NameClaim string `yaml:"name_claim"`
	// GroupsClaim holds the user's groups (default "groups").
	GroupsClaim string `yaml:"groups_claim"`
	// AdminGroups makes members of any of these groups administrators. When
	// empty and LDAP has an admin_group_dn, the directory decides instead;
	// otherwise no OIDC user is an administrator.
	AdminGroups []string `yaml:"admin_groups"`
	// AllowedGroups, when set, restricts OIDC sign-in to members of any of
	// these groups.
	AllowedGroups []string `yaml:"allowed_groups"`
	// PictureHosts lists the hosts, besides the issuer's own, from which the
	// avatar URL of the ID token's "picture" claim may be downloaded (e.g.
	// "lh3.googleusercontent.com" for Google). The URL comes from the token,
	// so the portal fetches only from hosts named here.
	PictureHosts []string `yaml:"picture_hosts"`
	// ButtonLabel is the text of the sign-in button (default "Sign in with SSO").
	ButtonLabel string `yaml:"button_label"`
}

// Enabled reports whether OIDC sign-in is configured.
func (o OIDC) Enabled() bool { return o.Issuer != "" }

// Configured reports whether the LDAP directory is usable for authentication.
func (l LDAP) Configured() bool { return l.URL != "" && l.BindDNPattern != "" }

// PasswordLoginEnabled reports whether users may sign in with their directory
// password on the login form. False keeps LDAP for directory lookups only.
func (l LDAP) PasswordLoginEnabled() bool {
	return l.Configured() && (l.PasswordLogin == nil || *l.PasswordLogin)
}

// LDAP holds the OpenLDAP connection and group-resolution settings.
type LDAP struct {
	// URL is the server URL, e.g. "ldap://ldap.example.com:389".
	URL string `yaml:"url"`
	// BindDNPattern builds a user DN from the login, e.g.
	// "uid=%s,ou=people,dc=example,dc=com".
	BindDNPattern string `yaml:"bind_dn_pattern"`
	// AdminGroupDN is the group whose members are administrators.
	AdminGroupDN string `yaml:"admin_group_dn"`
	// MemberAttr is the attribute listing group members. For OpenLDAP this is
	// usually "memberUid" (value = uid) or "member" (value = full user DN).
	MemberAttr string `yaml:"member_attr"`
	// NameAttr is the attribute holding the user's display name (default "cn";
	// Active Directory often uses "displayName").
	NameAttr string `yaml:"name_attr"`
	// PhotoAttr is the binary attribute holding the user's photo/mugshot
	// (default "jpegPhoto"; Active Directory often uses "thumbnailPhoto"). Empty
	// disables photo lookups.
	PhotoAttr string `yaml:"photo_attr"`
	// SearchBindDN / SearchBindPassword is an optional service account used to
	// read group membership. If empty, the user's own connection is used.
	SearchBindDN       string `yaml:"search_bind_dn"`
	SearchBindPassword string `yaml:"search_bind_password"`
	// PasswordLogin lets users sign in with their directory password (default
	// true). Set it to false when sign-in goes through OIDC, so the password
	// form cannot bypass the provider's MFA: LDAP then only serves lookups
	// (photos, admin group, offboarding check). Requires oidc.
	PasswordLogin *bool `yaml:"password_login"`
	// StartTLS upgrades a plain ldap:// connection to TLS.
	StartTLS bool `yaml:"start_tls"`
	// InsecureSkipVerify disables TLS certificate verification (testing only).
	InsecureSkipVerify bool `yaml:"insecure_skip_verify"`
}

// Load reads and validates the configuration from path. The session key may be
// overridden by the WG_SESSION_KEY environment variable; if none is provided an
// ephemeral key is generated (sessions then reset on restart).
func Load(path string) (*Config, error) {
	c := &Config{
		Listen:   ":8080",
		Database: "/data/wgroster.db",
		VPNCIDR:  CIDRList{"10.0.0.0/16"},
		LDAP: LDAP{
			MemberAttr: "memberUid",
			PhotoAttr:  "jpegPhoto",
		},
		MaxPendingPerUser: defaultMaxPendingPerUser,
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if v := os.Getenv("WG_SESSION_KEY"); v != "" {
		c.SessionKey = v
	}
	if c.SessionKey == "" {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c.SessionKey = hex.EncodeToString(b)
		fmt.Fprintln(os.Stderr, "WARN: no session_key configured; generated an ephemeral one (sessions reset on restart)")
	} else if len(c.SessionKey) < minSessionKeyLen {
		// Sessions are HMAC-signed with this key; a weak key lets an attacker
		// forge admin sessions offline. Fail closed rather than warn.
		return nil, fmt.Errorf("session_key is too short (%d bytes); use at least %d bytes of random data, e.g. `openssl rand -hex 32`", len(c.SessionKey), minSessionKeyLen)
	}

	if !c.CookieSecure {
		fmt.Fprintln(os.Stderr, "WARN: cookie_secure is false; session cookies are sent over plain HTTP and can be captured. Enable it behind HTTPS.")
	}

	if len(c.VPNCIDR) == 0 {
		return nil, fmt.Errorf("vpn_cidr is required")
	}
	for _, cidr := range c.VPNCIDR {
		if strings.TrimSpace(cidr) == "" {
			return nil, fmt.Errorf("vpn_cidr entries must not be empty")
		}
	}

	c.SessionTTL = 12 * time.Hour
	if c.SessionTTLRaw != "" {
		d, err := time.ParseDuration(c.SessionTTLRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid session_ttl %q: %w", c.SessionTTLRaw, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("session_ttl must be positive")
		}
		c.SessionTTL = d
	}

	c.SessionMaxLifetime = 7 * 24 * time.Hour
	if c.SessionMaxLifetimeRaw != "" {
		d, err := time.ParseDuration(c.SessionMaxLifetimeRaw)
		if err != nil {
			return nil, fmt.Errorf("invalid session_max_lifetime %q: %w", c.SessionMaxLifetimeRaw, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("session_max_lifetime must be positive")
		}
		c.SessionMaxLifetime = d
	}
	if c.SessionMaxLifetime < c.SessionTTL {
		return nil, fmt.Errorf("session_max_lifetime (%s) must be >= session_ttl (%s)", c.SessionMaxLifetime, c.SessionTTL)
	}

	if c.LocalAdmin.Enabled() && c.LocalAdmin.PasswordHash == "" && c.LocalAdmin.Password == "" {
		return nil, fmt.Errorf("local_admin.username is set but no password or password_hash provided")
	}
	if c.LocalAdmin.Enabled() && c.LocalAdmin.PasswordHash == "" && c.LocalAdmin.Password != "" {
		fmt.Fprintln(os.Stderr, "WARN: local_admin uses a clear-text password; set password_hash (wgroster -hash-password) outside of development")
	}

	if err := c.loadOIDC(); err != nil {
		return nil, err
	}

	if c.LDAP.Configured() && !c.LDAP.PasswordLoginEnabled() && !c.OIDC.Enabled() {
		return nil, fmt.Errorf("ldap.password_login: false needs oidc: directory users would have no way to sign in")
	}

	// At least one authentication source must be usable.
	if !c.LDAP.Configured() && !c.LocalAdmin.Enabled() && !c.OIDC.Enabled() {
		return nil, fmt.Errorf("no authentication configured: set ldap.url + ldap.bind_dn_pattern, local_admin, or oidc")
	}

	if c.LDAP.Configured() && !strings.HasPrefix(strings.ToLower(c.LDAP.URL), "ldaps://") && !c.LDAP.StartTLS {
		fmt.Fprintln(os.Stderr, "WARN: LDAP is configured without TLS; bind credentials (including user passwords) cross the network in clear text. Use an ldaps:// URL or set ldap.start_tls.")
	}

	if c.SelfEnroll && c.SelfEnrollEndpoint == "" {
		return nil, fmt.Errorf("self_enroll requires self_enroll_endpoint (the endpoint name to enroll into)")
	}
	if c.MaxPendingPerUser < 0 {
		return nil, fmt.Errorf("max_pending_per_user must not be negative (0 lifts the cap)")
	}
	if c.PendingExpiryDays < 0 {
		return nil, fmt.Errorf("pending_expiry_days must not be negative")
	}
	if c.AuditRetentionDays < 0 {
		return nil, fmt.Errorf("audit_retention_days must not be negative")
	}

	if c.OrphanGraceDays < 0 {
		return nil, fmt.Errorf("orphan_grace_days must not be negative")
	}
	if c.OrphanAction == "" {
		c.OrphanAction = OrphanFlag
	}
	if c.OrphanAction != OrphanFlag && c.OrphanAction != OrphanDisable {
		return nil, fmt.Errorf("invalid orphan_action %q: use %q or %q", c.OrphanAction, OrphanFlag, OrphanDisable)
	}
	if c.DormantDays < 0 {
		return nil, fmt.Errorf("dormant_days must not be negative")
	}
	if c.DormantAction == "" {
		c.DormantAction = DormantFlag
	}
	if c.DormantAction != DormantFlag && c.DormantAction != DormantDisable {
		return nil, fmt.Errorf("invalid dormant_action %q: use %q or %q", c.DormantAction, DormantFlag, DormantDisable)
	}
	if v := os.Getenv("WG_PSK_KEY"); v != "" {
		c.PSKKey = v
	}
	if c.PSKKey != "" {
		k, err := psk.ParseKey(c.PSKKey)
		if err != nil {
			return nil, fmt.Errorf("invalid psk_key: %w", err)
		}
		c.PSKKeyBytes = k
	}
	if v := os.Getenv("WG_PSK_KEY_PREVIOUS"); v != "" {
		c.PSKKeyPrevious = v
	}
	if c.PSKKeyPrevious != "" {
		if c.PSKKeyBytes == nil {
			return nil, fmt.Errorf("psk_key_previous needs psk_key: it re-encrypts the stored keys with psk_key")
		}
		k, err := psk.ParseKey(c.PSKKeyPrevious)
		if err != nil {
			return nil, fmt.Errorf("invalid psk_key_previous: %w", err)
		}
		c.PSKKeyPreviousBytes = k
	}
	if c.RequirePSK && c.PSKKeyBytes == nil {
		return nil, fmt.Errorf("require_psk needs psk_key (or WG_PSK_KEY) to generate and read preshared keys")
	}
	// The check asks the directory whether a uid still exists, so it cannot run
	// without one. Fail loudly rather than silently never running.
	if c.OrphanGraceDays > 0 && !c.LDAP.Configured() {
		return nil, fmt.Errorf("orphan_grace_days requires LDAP (ldap.url + ldap.bind_dn_pattern)")
	}
	return c, nil
}

// loadOIDC applies the OIDC defaults and validates the block.
func (c *Config) loadOIDC() error {
	o := &c.OIDC
	if v := os.Getenv("WG_OIDC_CLIENT_SECRET"); v != "" {
		o.ClientSecret = v
	}
	if !o.Enabled() {
		return nil
	}
	if o.ClientID == "" {
		return fmt.Errorf("oidc.issuer is set but oidc.client_id is not")
	}
	if !strings.HasPrefix(o.Issuer, "https://") && !strings.HasPrefix(o.Issuer, "http://") {
		return fmt.Errorf("oidc.issuer must be an http(s) URL")
	}
	if strings.HasPrefix(o.Issuer, "http://") {
		fmt.Fprintln(os.Stderr, "WARN: oidc.issuer is not HTTPS; tokens and client secret cross the network in clear text.")
	}
	if o.RedirectURL == "" {
		if c.BaseURL == "" {
			return fmt.Errorf("oidc needs base_url (or oidc.redirect_url) to build its callback URL")
		}
		o.RedirectURL = strings.TrimRight(c.BaseURL, "/") + "/oidc/callback"
	}
	if len(o.Scopes) == 0 {
		o.Scopes = []string{"profile", "email"}
	}
	if o.UsernameClaim == "" {
		o.UsernameClaim = "preferred_username"
	}
	switch o.UsernameClaim {
	case "preferred_username", "email", "name", "nickname":
		// wgroster binds each login to the provider's subject at its first SSO
		// sign-in, which stops a later rename from taking an account over. A
		// login that never signed in through SSO has no binding yet, though: if
		// users can edit this claim, one of them can claim it first.
		fmt.Fprintf(os.Stderr, "WARN: oidc.username_claim is %q, a claim some providers let users edit. "+
			"Make sure yours does not (Keycloak: \"Edit username\" off), or use a claim only the provider sets.\n", o.UsernameClaim)
	}
	if o.NameClaim == "" {
		o.NameClaim = "name"
	}
	if o.GroupsClaim == "" {
		o.GroupsClaim = "groups"
	}
	if o.ButtonLabel == "" {
		o.ButtonLabel = "Sign in with SSO"
	}
	return nil
}
