package web

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/wgroster/wgroster/internal/ldap"
)

// sessionRecheckInterval is how often live sessions are held against the
// directory. A session lasts up to session_max_lifetime (7 days by default):
// without this, someone removed from the directory or from the admin group
// would keep their access — admin rights included — until it ran out.
const sessionRecheckInterval = 15 * time.Minute

// directory is what the session recheck asks of LDAP; *ldap.Authenticator
// provides it, tests substitute a fake.
type directory interface {
	LookupPresence(uid string) (ldap.Presence, error)
	AdminCheckEnabled() bool
	IsAdmin(uid string) (bool, error)
}

// RunSessionRecheck rechecks live sessions against the directory every
// sessionRecheckInterval. Cancel ctx to stop.
func (s *Server) RunSessionRecheck(ctx context.Context) {
	t := time.NewTicker(sessionRecheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.recheckSessions(time.Now())
		}
	}
}

// recheckSessions revokes the sessions of logins the directory no longer has,
// and brings the admin flag of the others in line with the admin group.
//
// Only a definite answer acts: a lookup that fails (outage, revoked service
// account, no anonymous reads) leaves the sessions as they are, and so does a
// round in which more than half the logins come back absent — the shape of a
// misconfigured directory (wrong base DN, bind DN pattern), not of departures.
// The local admin account is never touched; neither is the admin flag of
// single sign-on sessions when the provider's claims decide it (admin_groups).
func (s *Server) recheckSessions(now time.Time) {
	uids, err := s.store.LiveSessionOwners(now)
	if err != nil {
		log.Printf("session recheck: %v", err)
		return
	}
	ssoAdminFromDirectory := len(s.cfg.OIDC.AdminGroups) == 0
	var absent []string
	answered := 0
	for _, uid := range uids {
		state, err := s.dir.LookupPresence(uid)
		switch state {
		case ldap.PresenceAbsent:
			answered++
			absent = append(absent, uid)
			continue
		case ldap.PresencePresent:
			answered++
		default:
			if err != nil && !errors.Is(err, ldap.ErrProfileUnavailable) {
				log.Printf("session recheck: %q unresolved: %v", uid, err)
			}
			continue
		}
		if !s.dir.AdminCheckEnabled() {
			continue
		}
		admin, err := s.dir.IsAdmin(uid)
		if err != nil {
			log.Printf("session recheck: admin lookup for %q: %v", uid, err)
			continue
		}
		n, err := s.store.SetSessionsAdmin(uid, admin, ssoAdminFromDirectory)
		if err != nil {
			log.Printf("session recheck: admin flag of %q: %v", uid, err)
			continue
		}
		if n > 0 {
			action := "session.admin_revoked"
			if admin {
				action = "session.admin_granted"
			}
			log.Printf("session recheck: %s for %q (%d session(s))", action, uid, n)
			s.systemAudit(action, uid)
		}
	}

	if len(absent) == 0 {
		return
	}
	if answered > 1 && len(absent)*2 > answered {
		log.Printf("session recheck: %d of %d logins absent from the directory; refusing to revoke their sessions — check the directory configuration", len(absent), answered)
		return
	}
	for _, uid := range absent {
		n, err := s.store.DeleteDirectorySessions(uid)
		if err != nil {
			log.Printf("session recheck: revoke sessions of %q: %v", uid, err)
			continue
		}
		if n > 0 {
			log.Printf("session recheck: %q is no longer in the directory; revoked %d session(s)", uid, n)
			s.systemAudit("session.revoked", uid)
		}
	}
}
