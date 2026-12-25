package store

import (
	"database/sql"
	"errors"
	"time"
)

// Errors of BindOIDCIdentity.
var (
	// ErrOIDCLoginBound: the login is already bound to another provider
	// subject — someone else, or the same person with a recreated account.
	ErrOIDCLoginBound = errors.New("login is bound to another single sign-on identity")
	// ErrOIDCSubjectBound: the provider subject is already bound to another
	// login — the account was renamed at the provider.
	ErrOIDCSubjectBound = errors.New("single sign-on identity is bound to another login")
)

// BindOIDCIdentity checks the (issuer, subject) pair a single sign-on
// presents for login, binding them on first use. It returns nil when the pair
// is the one bound to login (or has just been bound to it), ErrOIDCLoginBound
// when login belongs to another pair, and ErrOIDCSubjectBound when the pair
// belongs to another login. login must already be folded.
func (s *Store) BindOIDCIdentity(login, issuer, subject string, now time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var boundIss, boundSub string
	err = tx.QueryRow(`SELECT issuer, subject FROM oidc_identity WHERE login = ?`, login).Scan(&boundIss, &boundSub)
	switch {
	case err == nil:
		if boundIss == issuer && boundSub == subject {
			return nil
		}
		return ErrOIDCLoginBound
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}

	var other string
	err = tx.QueryRow(`SELECT login FROM oidc_identity WHERE issuer = ? AND subject = ?`, issuer, subject).Scan(&other)
	switch {
	case err == nil:
		return ErrOIDCSubjectBound
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}

	if _, err := tx.Exec(`INSERT INTO oidc_identity (login, issuer, subject, bound_at) VALUES (?, ?, ?, ?)`,
		login, issuer, subject, now.Unix()); err != nil {
		return err
	}
	return tx.Commit()
}

// UnbindOIDCIdentity forgets the single sign-on identity bound to login, so
// that its next sign-in binds afresh. It reports whether there was one.
func (s *Store) UnbindOIDCIdentity(login string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM oidc_identity WHERE login = ?`, login)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
