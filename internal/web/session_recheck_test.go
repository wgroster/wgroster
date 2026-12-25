package web

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/wgroster/wgroster/internal/auth"
	"github.com/wgroster/wgroster/internal/ldap"
	"github.com/wgroster/wgroster/internal/store"
)

// fakeDirectory answers the session recheck from maps: a login missing from
// present is unresolved (lookup error), not absent.
type fakeDirectory struct {
	present map[string]bool // login -> in the directory
	admins  map[string]bool
}

func (d *fakeDirectory) LookupPresence(uid string) (ldap.Presence, error) {
	p, ok := d.present[uid]
	switch {
	case !ok:
		return ldap.PresenceUnknown, errors.New("directory unreachable")
	case p:
		return ldap.PresencePresent, nil
	}
	return ldap.PresenceAbsent, nil
}
func (d *fakeDirectory) AdminCheckEnabled() bool          { return d.admins != nil }
func (d *fakeDirectory) IsAdmin(uid string) (bool, error) { return d.admins[uid], nil }

// recheckFixture is a server with a fake directory and one session per entry.
func recheckFixture(t *testing.T, dir *fakeDirectory, sessions map[string]func(*auth.Manager) (*auth.Session, error)) (*Server, map[string]string) {
	t.Helper()
	srv, _, _, _ := testServer(t) // also holds a local admin session for "admin"
	srv.dir = dir
	sids := map[string]string{}
	for name, issue := range sessions {
		sess, err := issue(srv.sess)
		if err != nil {
			t.Fatal(err)
		}
		sids[name] = sess.SID
	}
	return srv, sids
}

func ldapSession(uid string, admin bool) func(*auth.Manager) (*auth.Session, error) {
	return func(m *auth.Manager) (*auth.Session, error) {
		return m.Issue(httptest.NewRecorder(), uid, "", admin, false)
	}
}

func ssoSession(uid string, admin bool) func(*auth.Manager) (*auth.Session, error) {
	return func(m *auth.Manager) (*auth.Session, error) {
		return m.IssueSSO(httptest.NewRecorder(), uid, "", admin)
	}
}

func localSession(uid string) func(*auth.Manager) (*auth.Session, error) {
	return func(m *auth.Manager) (*auth.Session, error) {
		return m.Issue(httptest.NewRecorder(), uid, "", true, true)
	}
}

// sessionState says whether the session survives and whether it is admin.
func sessionState(t *testing.T, srv *Server, sid string) (alive, admin bool) {
	t.Helper()
	s, err := srv.store.Session(sid)
	if errors.Is(err, auth.ErrNoSession) {
		return false, false
	}
	if err != nil {
		t.Fatal(err)
	}
	return true, s.Admin
}

func auditCount(t *testing.T, srv *Server, action string) int {
	t.Helper()
	e, err := srv.store.FindAudit(store.AuditFilter{Action: action}, 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(e)
}

// TestRecheckSessionsFollowsDirectory: a departed user's sessions are revoked,
// admin rights follow the admin group both ways, and the local admin account
// is left alone even when the directory has an entry of that name missing.
func TestRecheckSessionsFollowsDirectory(t *testing.T) {
	dir := &fakeDirectory{
		present: map[string]bool{"alice": true, "bob": true, "carol": true, "dave": false, "root": false},
		admins:  map[string]bool{"bob": true},
	}
	srv, sid := recheckFixture(t, dir, map[string]func(*auth.Manager) (*auth.Session, error){
		"alice": ldapSession("alice", true),  // removed from the admin group
		"bob":   ldapSession("bob", false),   // added to it
		"carol": ldapSession("carol", false), // unchanged
		"dave":  ldapSession("dave", false),  // left the company
		"root":  localSession("root"),        // local admin; "root" absent from LDAP
	})
	srv.recheckSessions(time.Now())

	for name, want := range map[string][2]bool{
		"alice": {true, false}, "bob": {true, true}, "carol": {true, false},
		"dave": {false, false}, "root": {true, true},
	} {
		if alive, admin := sessionState(t, srv, sid[name]); alive != want[0] || admin != want[1] {
			t.Errorf("%s: alive=%v admin=%v, want alive=%v admin=%v", name, alive, admin, want[0], want[1])
		}
	}
	for action, want := range map[string]int{"session.revoked": 1, "session.admin_revoked": 1, "session.admin_granted": 1} {
		if n := auditCount(t, srv, action); n != want {
			t.Errorf("%d %s audit entries, want %d", n, action, want)
		}
	}
}

// TestRecheckSessionsOnlyActsOnDefiniteAnswers: an unreachable directory and a
// round where most logins come back absent (a misconfigured directory, not a
// wave of departures) leave every session in place.
func TestRecheckSessionsOnlyActsOnDefiniteAnswers(t *testing.T) {
	t.Run("directory unreachable", func(t *testing.T) {
		srv, sid := recheckFixture(t, &fakeDirectory{present: map[string]bool{}, admins: map[string]bool{}},
			map[string]func(*auth.Manager) (*auth.Session, error){"alice": ldapSession("alice", true)})
		srv.recheckSessions(time.Now())
		if alive, admin := sessionState(t, srv, sid["alice"]); !alive || !admin {
			t.Errorf("alice: alive=%v admin=%v, want her session untouched", alive, admin)
		}
	})
	t.Run("most logins absent", func(t *testing.T) {
		srv, sid := recheckFixture(t, &fakeDirectory{present: map[string]bool{"alice": false, "bob": false, "carol": true}},
			map[string]func(*auth.Manager) (*auth.Session, error){
				"alice": ldapSession("alice", false), "bob": ldapSession("bob", false), "carol": ldapSession("carol", false),
			})
		srv.recheckSessions(time.Now())
		for _, name := range []string{"alice", "bob", "carol"} {
			if alive, _ := sessionState(t, srv, sid[name]); !alive {
				t.Errorf("%s's session revoked in a round where most logins were absent", name)
			}
		}
	})
}

// TestRecheckSessionsSSOAdmin: when the provider's claims decide who is admin
// (admin_groups), the directory does not override an SSO session's flag; when
// they do not, the admin group applies to SSO sessions as to LDAP ones.
func TestRecheckSessionsSSOAdmin(t *testing.T) {
	for _, tc := range []struct {
		name        string
		adminGroups []string
		wantAdmin   bool
	}{
		{name: "admin from claims", adminGroups: []string{"vpn-admins"}, wantAdmin: true},
		{name: "admin from the directory", wantAdmin: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, sid := recheckFixture(t, &fakeDirectory{present: map[string]bool{"erin": true}, admins: map[string]bool{}},
				map[string]func(*auth.Manager) (*auth.Session, error){"erin": ssoSession("erin", true)})
			srv.cfg.OIDC.AdminGroups = tc.adminGroups
			srv.recheckSessions(time.Now())
			if alive, admin := sessionState(t, srv, sid["erin"]); !alive || admin != tc.wantAdmin {
				t.Errorf("erin: alive=%v admin=%v, want alive admin=%v", alive, admin, tc.wantAdmin)
			}
		})
	}
}
