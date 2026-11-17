package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBackupCopiesDataPrivately(t *testing.T) {
	st := newTestStore(t)
	if err := st.AddAudit("admin", "test.action", "target"); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := st.Backup(dest); err != nil {
		t.Fatalf("Backup: %v", err)
	}

	fi, err := os.Stat(dest)
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode != 0o600 {
		t.Errorf("backup mode = %o, want 600", mode)
	}

	restored, err := Open(dest)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	defer restored.Close()
	entries, err := restored.ListAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Action != "test.action" {
		t.Errorf("backup audit entries = %+v, want the one written before the backup", entries)
	}
}

func TestBackupRefusesToOverwrite(t *testing.T) {
	st := newTestStore(t)
	dest := filepath.Join(t.TempDir(), "backup.db")
	if err := os.WriteFile(dest, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := st.Backup(dest); err == nil {
		t.Fatal("Backup over an existing file succeeded, want an error")
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep me" {
		t.Errorf("existing file was modified: %q", got)
	}
}
