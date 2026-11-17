package store

import (
	"strings"
	"testing"
	"time"
)

func TestDeleteAuditBefore(t *testing.T) {
	st := newTestStore(t)
	for _, action := range []string{"a", "b", "c"} {
		if err := st.AddAudit("admin", action, "target"); err != nil {
			t.Fatal(err)
		}
	}
	// Entries are stamped with time.Now(), so a past cutoff keeps everything.
	n, err := st.DeleteAuditBefore(time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("deleted %d entries with a past cutoff, want 0", n)
	}
	if entries, err := st.ListAudit(10); err != nil || len(entries) != 3 {
		t.Fatalf("ListAudit = %d entries, err %v", len(entries), err)
	}

	n, err = st.DeleteAuditBefore(time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("deleted %d entries, want 3", n)
	}
	if entries, err := st.ListAudit(10); err != nil || len(entries) != 0 {
		t.Fatalf("ListAudit after pruning = %d entries, err %v", len(entries), err)
	}
}

func TestListAuditRespectsLimit(t *testing.T) {
	st := newTestStore(t)
	for i := 0; i < 5; i++ {
		if err := st.AddAudit("admin", "action", "target"); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := st.ListAudit(2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	// Newest first.
	if entries[0].ID < entries[1].ID {
		t.Errorf("entries are not newest-first: %d then %d", entries[0].ID, entries[1].ID)
	}
}

func TestFindAuditFilters(t *testing.T) {
	st := newTestStore(t)
	day := func(d int) time.Time { return time.Date(2026, 3, d, 12, 0, 0, 0, time.UTC) }
	for _, e := range []struct {
		ts                    time.Time
		actor, action, target string
	}{
		{day(1), "alice", "machine.approve", "bob/laptop"},
		{day(2), "system", "machine.dormant", "bob/phone"},
		{day(3), "alice", "endpoint.create", "paris"},
		{day(4), "carol", "machine.approve", "100%_done"},
	} {
		if _, err := st.db.Exec(`INSERT INTO audit_log (ts, actor, action, target) VALUES (?, ?, ?, ?)`,
			e.ts.Unix(), e.actor, e.action, e.target); err != nil {
			t.Fatal(err)
		}
	}

	targets := func(f AuditFilter) []string {
		t.Helper()
		entries, err := st.FindAudit(f, 100)
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, e := range entries {
			out = append(out, e.Target)
		}
		return out
	}
	for name, tc := range map[string]struct {
		f    AuditFilter
		want []string
	}{
		"none":               {AuditFilter{}, []string{"100%_done", "paris", "bob/phone", "bob/laptop"}},
		"query any column":   {AuditFilter{Query: "BOB"}, []string{"bob/phone", "bob/laptop"}},
		"query on action":    {AuditFilter{Query: "dormant"}, []string{"bob/phone"}},
		"percent literal":    {AuditFilter{Query: "0%"}, []string{"100%_done"}},
		"underscore literal": {AuditFilter{Query: "%_d"}, []string{"100%_done"}},
		"wildcard is not":    {AuditFilter{Query: "b_b"}, []string{}},
		"actor":              {AuditFilter{Actor: "alice"}, []string{"paris", "bob/laptop"}},
		"action":             {AuditFilter{Action: "machine.approve"}, []string{"100%_done", "bob/laptop"}},
		"since inclusive":    {AuditFilter{Since: day(3)}, []string{"100%_done", "paris"}},
		"until exclusive":    {AuditFilter{Until: day(2)}, []string{"bob/laptop"}},
		"combined":           {AuditFilter{Actor: "alice", Since: day(2), Until: day(4)}, []string{"paris"}},
	} {
		if got := targets(tc.f); strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}

	actors, err := st.AuditActors()
	if err != nil || strings.Join(actors, ",") != "alice,carol,system" {
		t.Errorf("AuditActors = %q, %v", actors, err)
	}
	actions, err := st.AuditActions()
	if err != nil || strings.Join(actions, ",") != "endpoint.create,machine.approve,machine.dormant" {
		t.Errorf("AuditActions = %q, %v", actions, err)
	}
}
