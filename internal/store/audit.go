package store

import (
	"strings"
	"time"
)

// AuditEntry is one recorded administrative action.
type AuditEntry struct {
	ID     int64
	TS     time.Time
	Actor  string
	Action string
	Target string
}

// AddAudit records an administrative action.
func (s *Store) AddAudit(actor, action, target string) error {
	_, err := s.db.Exec(
		`INSERT INTO audit_log (ts, actor, action, target) VALUES (?, ?, ?, ?)`,
		time.Now().Unix(), actor, action, target)
	return err
}

// DeleteAuditBefore removes audit entries older than cutoff and returns how many
// were deleted. The audit log is append-only and otherwise grows without bound.
func (s *Store) DeleteAuditBefore(cutoff time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM audit_log WHERE ts < ?`, cutoff.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// AuditFilter narrows an audit query. Zero fields do not filter.
type AuditFilter struct {
	Query  string    // case-insensitive substring of the actor, action or target
	Actor  string    // exact actor
	Action string    // exact action
	Since  time.Time // entries at or after this instant
	Until  time.Time // entries strictly before this instant
}

// IsZero reports whether the filter matches every entry.
func (f AuditFilter) IsZero() bool { return f == AuditFilter{} }

// likeEscaper escapes the LIKE wildcards so a search for "100%" or "a_b" matches
// those characters literally (used with ESCAPE '\').
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// ListAudit returns the most recent audit entries (newest first).
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	return s.FindAudit(AuditFilter{}, limit)
}

// FindAudit returns the most recent audit entries matching f (newest first),
// at most limit of them.
func (s *Store) FindAudit(f AuditFilter, limit int) ([]AuditEntry, error) {
	var since, until int64
	if !f.Since.IsZero() {
		since = f.Since.Unix()
	}
	if !f.Until.IsZero() {
		until = f.Until.Unix()
	}
	// One static statement: an empty/zero parameter disables its clause.
	// SQLite's LIKE is case-insensitive for ASCII.
	rows, err := s.db.Query(`SELECT id, ts, actor, action, target FROM audit_log
		WHERE (?1 = '' OR actor LIKE ?2 ESCAPE '\' OR action LIKE ?2 ESCAPE '\' OR target LIKE ?2 ESCAPE '\')
		  AND (?3 = '' OR actor = ?3)
		  AND (?4 = '' OR action = ?4)
		  AND (?5 = 0 OR ts >= ?5)
		  AND (?6 = 0 OR ts < ?6)
		ORDER BY id DESC LIMIT ?7`,
		f.Query, "%"+likeEscaper.Replace(f.Query)+"%", f.Actor, f.Action, since, until, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.Action, &e.Target); err != nil {
			return nil, err
		}
		e.TS = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditActors returns every distinct actor in the audit log, sorted.
func (s *Store) AuditActors() ([]string, error) {
	return s.queryStrings(`SELECT DISTINCT actor FROM audit_log ORDER BY actor`)
}

// AuditActions returns every distinct action in the audit log, sorted.
func (s *Store) AuditActions() ([]string, error) {
	return s.queryStrings(`SELECT DISTINCT action FROM audit_log ORDER BY action`)
}

// queryStrings runs a query returning a single text column.
func (s *Store) queryStrings(query string) ([]string, error) {
	rows, err := s.db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
