package store

import (
	"errors"
	"fmt"
	"os"
)

// Backup writes a consistent, compacted copy of the database to dest with
// VACUUM INTO. It is safe to run while the portal is serving requests: SQLite
// takes a read transaction, so the copy reflects a single point in time and
// includes everything committed to the WAL.
//
// dest must not exist yet. It is created 0600 up front because the copy holds
// the same secrets as the live database (upload tokens, password hashes,
// photos) and must never be readable under the process umask; VACUUM INTO
// accepts an existing empty file as its target.
func (s *Store) Backup(dest string) error {
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create backup file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("create backup file: %w", err)
	}
	if _, err := s.db.Exec(`VACUUM INTO ?`, dest); err != nil {
		// Do not leave an empty or partial file that looks like a backup.
		return errors.Join(fmt.Errorf("backup: %w", err), os.Remove(dest))
	}
	return nil
}
