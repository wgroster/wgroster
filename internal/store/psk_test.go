package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wgroster/wgroster/internal/psk"
)

func pskCipher(t *testing.T, fill byte) *psk.Cipher {
	t.Helper()
	c, err := psk.NewCipher(bytes.Repeat([]byte{fill}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// newPSKStore opens a store with preshared keys enabled, plus two endpoints.
func newPSKStore(t *testing.T) (st *Store, path string, a, b *Endpoint) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "test.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	st.SetPSKCipher(pskCipher(t, 1))
	a = &Endpoint{Name: "paris", PublicKey: "pa", HostPort: "p:1", UploadToken: "ta"}
	b = &Endpoint{Name: "lyon", PublicKey: "pb", HostPort: "l:1", UploadToken: "tb"}
	for _, e := range []*Endpoint{a, b} {
		if err := st.CreateEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	return st, path, a, b
}

func newMachine(t *testing.T, st *Store, key string) *Machine {
	t.Helper()
	m := &Machine{OwnerUID: "alice", Name: key, PublicKey: key}
	if err := st.CreateMachine(m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestApproveGivesEachLinkItsOwnPSK(t *testing.T) {
	st, _, a, b := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID, b.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	keys, err := st.MachinePSKs(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || !psk.Valid(keys[a.ID]) || !psk.Valid(keys[b.ID]) {
		t.Fatalf("want a valid key on both links, got %d", len(keys))
	}
	if keys[a.ID] == keys[b.ID] {
		t.Error("two links share a preshared key")
	}
	// The concentrator side reads the same key for the same pair.
	onA, _ := st.EndpointPSKs(a.ID)
	if onA[m.ID] != keys[a.ID] {
		t.Error("EndpointPSKs and MachinePSKs disagree on the paris link")
	}
}

// Every admin save rewrites the endpoint list: a link that stays must keep its
// key (the device already uses it), a new one gets a new key, and a removed
// one takes its key with it.
func TestReassigningKeepsTheKeysOfLinksThatStay(t *testing.T) {
	st, _, a, b := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	before, _ := st.MachinePSKs(m.ID)

	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID, b.ID, b.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	after, _ := st.MachinePSKs(m.ID)
	if after[a.ID] != before[a.ID] {
		t.Error("saving the machine changed the key of a link that stayed")
	}
	if !psk.Valid(after[b.ID]) {
		t.Error("the new link got no key")
	}

	if err := st.SetMachineAssignment(m.ID, "10.0.0.5", []int64{b.ID}); err != nil {
		t.Fatal(err)
	}
	final, _ := st.MachinePSKs(m.ID)
	if len(final) != 1 || final[b.ID] != after[b.ID] {
		t.Errorf("after dropping paris: %d key(s), lyon kept=%v", len(final), final[b.ID] == after[b.ID])
	}
}

func TestApproveExistingPeerAddsNoKey(t *testing.T) {
	st, _, a, b := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	before, _ := st.MachinePSKs(m.ID)
	// Linking a peer the lyon hub already carries without a key.
	if err := st.ApproveExistingPeer(m.ID, "10.0.0.5", []int64{a.ID, b.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	after, _ := st.MachinePSKs(m.ID)
	if _, has := after[b.ID]; has {
		t.Error("a link to a peer configured without a key got one")
	}
	if after[a.ID] != before[a.ID] {
		t.Error("the existing link lost its key")
	}
}

func TestGenerateMachinePSKsFillsOrRotates(t *testing.T) {
	st, _, a, b := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveExistingPeer(m.ID, "10.0.0.5", []int64{a.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMachineEndpoints(m.ID, []int64{a.ID, b.ID}); err != nil {
		t.Fatal(err)
	}
	start, _ := st.MachinePSKs(m.ID)
	if len(start) != 1 {
		t.Fatalf("setup: want only lyon keyed, got %d key(s)", len(start))
	}

	n, err := st.GenerateMachinePSKs(m.ID, false)
	if err != nil || n != 1 {
		t.Fatalf("fill: n=%d err=%v, want 1 key written", n, err)
	}
	filled, _ := st.MachinePSKs(m.ID)
	if len(filled) != 2 || filled[b.ID] != start[b.ID] {
		t.Error("filling the missing key touched the one already there")
	}
	if n, _ := st.GenerateMachinePSKs(m.ID, false); n != 0 {
		t.Errorf("nothing left to fill, yet %d key(s) written", n)
	}

	n, err = st.GenerateMachinePSKs(m.ID, true)
	if err != nil || n != 2 {
		t.Fatalf("rotate: n=%d err=%v", n, err)
	}
	rotated, _ := st.MachinePSKs(m.ID)
	for eid, k := range filled {
		if rotated[eid] == k {
			t.Errorf("endpoint %d: rotation kept the old key", eid)
		}
	}
}

// The acceptance check "a dump of the table shows no key in clear": read the
// raw column, then the database files themselves.
func TestPSKsAreEncryptedAtRest(t *testing.T) {
	st, path, a, b := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID, b.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	keys, _ := st.MachinePSKs(m.ID)

	rows, err := st.db.Query(`SELECT psk FROM machine_endpoint`)
	if err != nil {
		t.Fatal(err)
	}
	var stored []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			t.Fatal(err)
		}
		stored = append(stored, v)
	}
	rows.Close()
	for _, v := range stored {
		if !strings.HasPrefix(v, "v1:") {
			t.Errorf("stored value %q is not a sealed key", v)
		}
		for _, k := range keys {
			if strings.Contains(v, k) {
				t.Error("a preshared key is stored in clear")
			}
		}
	}

	st.Close() // checkpoint the WAL into the main file
	for _, f := range []string{path, path + "-wal"} {
		data, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if bytes.Contains(data, []byte(k)) {
				t.Errorf("%s holds a preshared key in clear", filepath.Base(f))
			}
		}
	}
}

func TestVerifyPSKsCatchesAMissingOrWrongKey(t *testing.T) {
	st, path, a, _ := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	if n, err := st.VerifyPSKs(); err != nil || n != 1 {
		t.Fatalf("right key: n=%d err=%v", n, err)
	}
	st.Close()

	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if _, err := again.VerifyPSKs(); !errors.Is(err, ErrNoPSKKey) {
		t.Errorf("no key configured: err=%v, want ErrNoPSKKey", err)
	}
	if _, err := again.MachinePSKs(m.ID); err == nil {
		t.Error("a config could be built without the key it needs")
	}
	again.SetPSKCipher(pskCipher(t, 2))
	if _, err := again.VerifyPSKs(); !errors.Is(err, psk.ErrUndecryptable) {
		t.Errorf("wrong key: err=%v, want ErrUndecryptable", err)
	}
}

func TestNoKeyIsGeneratedWithoutACipher(t *testing.T) {
	st := newTestStore(t)
	e := &Endpoint{Name: "paris", PublicKey: "pa", HostPort: "p:1", UploadToken: "ta"}
	if err := st.CreateEndpoint(e); err != nil {
		t.Fatal(err)
	}
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{e.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	if keys, err := st.MachinePSKs(m.ID); err != nil || len(keys) != 0 {
		t.Errorf("keys=%d err=%v, want none", len(keys), err)
	}
	if _, err := st.GenerateMachinePSKs(m.ID, false); !errors.Is(err, ErrNoPSKKey) {
		t.Errorf("err=%v, want ErrNoPSKKey", err)
	}
}

func TestNewPublicKeyGetsFreshPSKs(t *testing.T) {
	st, _, a, b := newPSKStore(t)
	m := newMachine(t, st, "k1")
	if err := st.ApproveExistingPeer(m.ID, "10.0.0.5", []int64{a.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetMachineEndpoints(m.ID, []int64{a.ID, b.ID}); err != nil {
		t.Fatal(err)
	}
	start, _ := st.MachinePSKs(m.ID) // lyon keyed, paris not

	// An edit that keeps the key keeps the preshared keys as they are.
	if _, err := st.UpdateOwnMachine(m.ID, "renamed", "k1", "laptop"); err != nil {
		t.Fatal(err)
	}
	if same, _ := st.MachinePSKs(m.ID); len(same) != 1 || same[b.ID] != start[b.ID] {
		t.Fatal("a rename changed the preshared keys")
	}

	// The owner's new key: every link gets a fresh one.
	if _, err := st.UpdateOwnMachine(m.ID, "renamed", "k2", "laptop"); err != nil {
		t.Fatal(err)
	}
	owner, _ := st.MachinePSKs(m.ID)
	if len(owner) != 2 || owner[b.ID] == start[b.ID] {
		t.Fatalf("owner key change: %d key(s), lyon rotated=%v", len(owner), owner[b.ID] != start[b.ID])
	}

	// Same through the admin edit.
	if err := st.UpdateMachineIdentity(m.ID, "renamed", "k3", "laptop"); err != nil {
		t.Fatal(err)
	}
	admin, _ := st.MachinePSKs(m.ID)
	for eid, k := range owner {
		if admin[eid] == k {
			t.Errorf("admin key change kept the key of endpoint %d", eid)
		}
	}
	if err := st.UpdateMachineIdentity(m.ID, "again", "k3", "laptop"); err != nil {
		t.Fatal(err)
	}
	if kept, _ := st.MachinePSKs(m.ID); kept[a.ID] != admin[a.ID] {
		t.Error("an admin edit without a key change rotated the keys")
	}
}

func TestReencryptPSKsRotatesTheEncryptionKey(t *testing.T) {
	st, path, a, b := newPSKStore(t) // sealed with pskCipher(1)
	m := newMachine(t, st, "k1")
	if err := st.ApproveMachine(m.ID, "10.0.0.5", []int64{a.ID, b.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	before, _ := st.MachinePSKs(m.ID)
	st.Close()

	again, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	again.SetPSKCipher(pskCipher(t, 2))
	if _, err := again.VerifyPSKs(); err == nil {
		t.Fatal("setup: the new key already opens the old rows")
	}
	n, err := again.ReencryptPSKs(pskCipher(t, 1))
	if err != nil || n != 2 {
		t.Fatalf("re-encrypt: n=%d err=%v", n, err)
	}
	if _, err := again.VerifyPSKs(); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	after, _ := again.MachinePSKs(m.ID)
	for eid, k := range before {
		if after[eid] != k {
			t.Error("rotating psk_key changed a preshared key: devices would break")
		}
	}
	// Running it again (psk_key_previous left in place) is a no-op.
	if n, err := again.ReencryptPSKs(pskCipher(t, 1)); err != nil || n != 0 {
		t.Errorf("second run: n=%d err=%v", n, err)
	}
}
