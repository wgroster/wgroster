package store

import (
	"bytes"
	"testing"
)

func TestUserProfileRoundTrip(t *testing.T) {
	st := newTestStore(t)

	// Unknown user: no profile, no photo.
	if _, _, _, found, err := st.UserProfileMeta("ghost"); err != nil || found {
		t.Fatalf("UserProfileMeta(ghost) = found %v, err %v", found, err)
	}
	if _, _, ok, err := st.UserPhoto("ghost"); err != nil || ok {
		t.Fatalf("UserPhoto(ghost) = ok %v, err %v", ok, err)
	}

	// Name only, no photo.
	if err := st.UpsertUserProfile("alice", "Alice Martin", nil, ""); err != nil {
		t.Fatal(err)
	}
	name, hasPhoto, fetchedAt, found, err := st.UserProfileMeta("alice")
	if err != nil || !found {
		t.Fatalf("meta: found %v err %v", found, err)
	}
	if name != "Alice Martin" || hasPhoto {
		t.Errorf("meta = %q hasPhoto=%v, want name set and no photo", name, hasPhoto)
	}
	if fetchedAt.IsZero() {
		t.Error("expected a non-zero fetched_at")
	}

	// Add a photo via upsert; it should replace the row and report a photo.
	photo := []byte{0x89, 'P', 'N', 'G', 1, 2, 3}
	if err := st.UpsertUserProfile("alice", "Alice Martin", photo, "image/png"); err != nil {
		t.Fatal(err)
	}
	_, hasPhoto, _, _, _ = st.UserProfileMeta("alice")
	if !hasPhoto {
		t.Error("expected hasPhoto after upsert with a photo")
	}
	got, ptype, ok, err := st.UserPhoto("alice")
	if err != nil || !ok {
		t.Fatalf("UserPhoto: ok %v err %v", ok, err)
	}
	if !bytes.Equal(got, photo) || ptype != "image/png" {
		t.Errorf("UserPhoto = %v %q, want %v image/png", got, ptype, photo)
	}

	// Clearing the photo (nil) makes UserPhoto report absent again.
	if err := st.UpsertUserProfile("alice", "Alice Martin", nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.UserPhoto("alice"); ok {
		t.Error("expected no photo after clearing it")
	}
}

// TestRefreshDirectoryProfileKeepsSSOPhoto: the background directory refresh
// does not erase a photo that came from single sign-on when the directory has
// none, but a directory photo replaces it, and a directory photo the directory
// no longer has is cleared as before.
func TestRefreshDirectoryProfileKeepsSSOPhoto(t *testing.T) {
	st := newTestStore(t)
	sso, dir := []byte("sso-photo"), []byte("dir-photo")
	photoOf := func(uid string) string {
		t.Helper()
		p, _, _, err := st.UserPhoto(uid)
		if err != nil {
			t.Fatal(err)
		}
		return string(p)
	}

	if err := st.UpsertSSOProfile("alice", "Alice", sso, "image/png"); err != nil {
		t.Fatal(err)
	}
	if err := st.RefreshDirectoryProfile("alice", "Alice Martin", nil, ""); err != nil {
		t.Fatal(err)
	}
	if got := photoOf("alice"); got != "sso-photo" {
		t.Errorf("directory without photo: photo = %q, want the SSO one kept", got)
	}
	if name, _, _, _, err := st.UserProfileMeta("alice"); err != nil || name != "Alice Martin" {
		t.Errorf("name = %q (%v), want the directory's", name, err)
	}

	if err := st.RefreshDirectoryProfile("alice", "Alice Martin", dir, "image/jpeg"); err != nil {
		t.Fatal(err)
	}
	if got := photoOf("alice"); got != "dir-photo" {
		t.Errorf("directory with a photo: photo = %q, want the directory's", got)
	}
	if err := st.RefreshDirectoryProfile("alice", "Alice Martin", nil, ""); err != nil {
		t.Fatal(err)
	}
	if got := photoOf("alice"); got != "" {
		t.Errorf("directory photo removed: photo = %q, want none", got)
	}

	// A name-only update leaves the photo alone.
	if err := st.UpsertSSOProfile("bob", "Bob", sso, "image/png"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProfileName("bob", "Bob Durand"); err != nil {
		t.Fatal(err)
	}
	if got := photoOf("bob"); got != "sso-photo" {
		t.Errorf("name-only update: photo = %q, want it kept", got)
	}
}
