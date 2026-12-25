package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/wgroster/wgroster/internal/auth"
)

// CreateSession persists a new server-side session.
func (s *Store) CreateSession(sess *auth.Session) error {
	_, err := s.db.Exec(
		`INSERT INTO session (sid, uid, name, admin, local, sso, csrf, issued_at, expiry)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.SID, sess.UID, sess.Name, boolToInt(sess.Admin), boolToInt(sess.Local), boolToInt(sess.SSO),
		sess.CSRF, sess.IssuedAt.Unix(), sess.Expiry.Unix())
	return err
}

// Session returns the session for sid, or auth.ErrNoSession when it does not
// exist (revoked, expired-and-swept, or never issued).
func (s *Store) Session(sid string) (*auth.Session, error) {
	var (
		sess              auth.Session
		admin, local, sso int
		issuedAt, expiry  int64
	)
	err := s.db.QueryRow(
		`SELECT sid, uid, name, admin, local, sso, csrf, issued_at, expiry
		   FROM session WHERE sid = ?`, sid).
		Scan(&sess.SID, &sess.UID, &sess.Name, &admin, &local, &sso, &sess.CSRF, &issuedAt, &expiry)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, auth.ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	sess.Admin = admin != 0
	sess.Local = local != 0
	sess.SSO = sso != 0
	sess.IssuedAt = time.Unix(issuedAt, 0)
	sess.Expiry = time.Unix(expiry, 0)
	return &sess, nil
}

// TouchSession extends a session's expiry (sliding refresh).
func (s *Store) TouchSession(sid string, expiry time.Time) error {
	_, err := s.db.Exec(`UPDATE session SET expiry = ? WHERE sid = ?`, expiry.Unix(), sid)
	return err
}

// DeleteSession removes a single session (logout on this device).
func (s *Store) DeleteSession(sid string) error {
	_, err := s.db.Exec(`DELETE FROM session WHERE sid = ?`, sid)
	return err
}

// DeleteSessionsByUID removes every session for a user (e.g. on password
// change), revoking all of that user's logins across devices.
func (s *Store) DeleteSessionsByUID(uid string) error {
	_, err := s.db.Exec(`DELETE FROM session WHERE uid = ?`, uid)
	return err
}

// DeleteExpiredSessions purges sessions whose expiry has passed and returns how
// many rows were removed.
func (s *Store) DeleteExpiredSessions(now time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM session WHERE expiry < ?`, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LiveSessionOwners returns the logins that hold an unexpired session obtained
// through the directory or single sign-on — the local admin account is not the
// directory's to judge.
func (s *Store) LiveSessionOwners(now time.Time) ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT uid FROM session WHERE local = 0 AND expiry >= ? ORDER BY uid`, now.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var uid string
		if err := rows.Scan(&uid); err != nil {
			return nil, err
		}
		out = append(out, uid)
	}
	return out, rows.Err()
}

// DeleteDirectorySessions revokes the directory and single sign-on sessions of
// uid, leaving a local admin session of the same name alone, and returns how
// many there were.
func (s *Store) DeleteDirectorySessions(uid string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM session WHERE uid = ? AND local = 0`, uid)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SetSessionsAdmin sets the admin flag of uid's directory sessions to admin and
// returns how many changed. Single sign-on sessions are included only with
// includeSSO: when the provider's claims decide who is admin, the directory
// has no say over them.
func (s *Store) SetSessionsAdmin(uid string, admin, includeSSO bool) (int64, error) {
	res, err := s.db.Exec(
		`UPDATE session SET admin = ?1 WHERE uid = ?2 AND local = 0 AND admin <> ?1 AND (sso = 0 OR ?3 = 1)`,
		boolToInt(admin), uid, boolToInt(includeSSO))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
