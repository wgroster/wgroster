package web

import (
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wgroster/wgroster/internal/store"
)

// runAgent runs scripts/wgroster-agent.sh in reconcile mode with stub curl and
// wg binaries: curl serves peerList as the expected-peers answer, and wg
// records the file it is asked to syncconf. It returns that file's content
// ("" when syncconf was not called), the script's stderr and its error.
func runAgent(t *testing.T, peerList string) (applied, stderr string, err error) {
	t.Helper()
	applied, _, stderr, err = runAgentWithDump(t, peerList, "")
	return applied, stderr, err
}

// runAgentWithDump is runAgent with "wg show" printing dump; it also returns
// what the agent uploaded as status.
func runAgentWithDump(t *testing.T, peerList, dump string, env ...string) (applied, uploaded, stderr string, err error) {
	t.Helper()
	sh, lookErr := exec.LookPath("sh")
	if lookErr != nil {
		t.Skip("no sh available")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	peersFile := filepath.Join(dir, "peers")
	appliedFile := filepath.Join(dir, "applied")
	dumpFile := filepath.Join(dir, "dump")
	uploadFile := filepath.Join(dir, "upload")
	if err := os.WriteFile(peersFile, []byte(peerList), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dumpFile, []byte(dump), 0o600); err != nil {
		t.Fatal(err)
	}
	stubs := map[string]string{
		// The status push reads the dump from stdin; the expected-peers pull
		// prints the list.
		"curl": `case "$*" in *expected-peers*) cat "$FAKE_PEERS" ;; *) cat >"$FAKE_UPLOAD" ;; esac`,
		"wg":   `case "$1" in show) cat "$FAKE_DUMP" ;; syncconf) cp "$3" "$FAKE_APPLIED" ;; esac`,
	}
	for name, body := range stubs {
		//nolint:gosec // the stubs must be executable to stand in for curl and wg
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command(sh, filepath.Join("..", "..", "scripts", "wgroster-agent.sh"))
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"WG_PORTAL_URL=http://portal", "WG_ENDPOINT_ID=1", "WG_TOKEN=t", "WG_RECONCILE=1",
		"FAKE_PEERS="+peersFile, "FAKE_APPLIED="+appliedFile,
		"FAKE_DUMP="+dumpFile, "FAKE_UPLOAD="+uploadFile,
	)
	cmd.Env = append(cmd.Env, env...)
	var errBuf strings.Builder
	cmd.Stderr = &errBuf
	err = cmd.Run()
	if b, readErr := os.ReadFile(appliedFile); readErr == nil {
		applied = string(b)
	}
	if b, readErr := os.ReadFile(uploadFile); readErr == nil {
		uploaded = string(b)
	}
	return applied, uploaded, errBuf.String(), err
}

// expectedPeersWG fetches the format=wg list of the endpoint as its agent would.
func expectedPeersWG(t *testing.T, srv *Server, ep *store.Endpoint) string {
	t.Helper()
	r := httptest.NewRequest("GET", fmt.Sprintf("/api/endpoints/%d/expected-peers?format=wg", ep.ID), nil)
	r.Header.Set("Authorization", "Bearer "+ep.UploadToken)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("expected-peers: status %d", w.Code)
	}
	return w.Body.String()
}

func TestAgentReconcilesThePortalPeerList(t *testing.T) {
	srv, _, _, _ := testServer(t)
	ep := &store.Endpoint{Name: "paris", PublicKey: key(9), HostPort: "vpn:51820", AllowedIPs: "10.0.0.0/16", UploadToken: "tok"}
	if err := srv.store.CreateEndpoint(ep); err != nil {
		t.Fatal(err)
	}

	// No machine yet: the list is genuinely empty and must still be applied,
	// so removing the last machine of a hub takes effect.
	empty := expectedPeersWG(t, srv, ep)
	if want := expectedPeersTrailer + "0 peer(s)\n"; empty != want {
		t.Fatalf("empty list = %q, want %q", empty, want)
	}
	applied, stderr, err := runAgent(t, empty)
	if err != nil {
		t.Fatalf("agent on an empty list: %v\n%s", err, stderr)
	}
	if applied != empty {
		t.Errorf("syncconf got %q, want the empty list", applied)
	}

	for i, name := range []string{"laptop", "phone"} {
		m := &store.Machine{OwnerUID: "alice", Name: name, PublicKey: key(byte(i + 1))}
		if err := srv.store.CreateMachine(m); err != nil {
			t.Fatal(err)
		}
		if err := srv.store.ApproveMachine(m.ID, fmt.Sprintf("10.0.0.%d", i+5), []int64{ep.ID}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	full := expectedPeersWG(t, srv, ep)
	if !strings.HasSuffix(full, expectedPeersTrailer+"2 peer(s)\n") {
		t.Fatalf("list does not end with the 2-peer trailer:\n%s", full)
	}
	applied, stderr, err = runAgent(t, full)
	if err != nil {
		t.Fatalf("agent on a full list: %v\n%s", err, stderr)
	}
	if applied != full {
		t.Errorf("syncconf got:\n%s\nwant:\n%s", applied, full)
	}

	// Anything else is a damaged answer: the hub must be left alone, and the
	// run must fail so systemd reports it.
	cut := full[:strings.LastIndex(full, "[Peer]")]
	for name, body := range map[string]string{
		"empty body":     "",
		"html page":      "<html>502 Bad Gateway</html>\n",
		"no trailer":     strings.TrimSuffix(full, expectedPeersTrailer+"2 peer(s)\n"),
		"missing a peer": cut + expectedPeersTrailer + "2 peer(s)\n",
	} {
		applied, _, err := runAgent(t, body)
		if err == nil {
			t.Errorf("%s: agent succeeded, want a failure", name)
		}
		if applied != "" {
			t.Errorf("%s: syncconf was called with %q", name, applied)
		}
	}
}

// TestAgentRefusesWhatThePortalMustNotDecide: the agent applies the portal's
// own list, but not one that would make the hub route more than a host per
// peer, give two peers one address, step outside WG_PEER_CIDRS, or carry any
// directive the portal never emits — what a compromised portal would send.
func TestAgentRefusesWhatThePortalMustNotDecide(t *testing.T) {
	k1, k2 := key(1), key(2)
	peer := func(pub, allowed string) string {
		return "[Peer]\n# laptop (alice)\nPublicKey = " + pub + "\nAllowedIPs = " + allowed + "\n\n"
	}
	list := func(peers ...string) string {
		return strings.Join(peers, "") + expectedPeersTrailer + fmt.Sprintf("%d peer(s)\n", len(peers))
	}

	good := list(peer(k1, "10.0.0.5/32"), peer(k2, "fd00::5/128"))
	for name, env := range map[string][]string{
		"no WG_PEER_CIDRS":     nil,
		"inside WG_PEER_CIDRS": {"WG_PEER_CIDRS=10.0.0.0/16, 192.168.0.0/24"},
	} {
		applied, _, stderr, err := runAgentWithDump(t, good, "", env...)
		if err != nil || applied != good {
			t.Errorf("%s: a sound list was not applied (err=%v)\n%s", name, err, stderr)
		}
	}

	for name, tc := range map[string]struct {
		body string
		env  []string
	}{
		"default route":         {body: list(peer(k1, "0.0.0.0/0"))},
		"a subnet":              {body: list(peer(k1, "10.0.0.0/24"))},
		"IPv6 prefix":           {body: list(peer(k1, "fd00::/64"))},
		"two routes":            {body: list(peer(k1, "10.0.0.5/32, 10.1.0.0/16"))},
		"same address twice":    {body: list(peer(k1, "10.0.0.5/32"), peer(k2, "10.0.0.5/32"))},
		"outside WG_PEER_CIDRS": {body: list(peer(k1, "172.16.0.9/32")), env: []string{"WG_PEER_CIDRS=10.0.0.0/16"}},
		"bad WG_PEER_CIDRS":     {body: good, env: []string{"WG_PEER_CIDRS=10.0.0.0/40"}},
		"extra directive":       {body: list(strings.Replace(peer(k1, "10.0.0.5/32"), "AllowedIPs", "Endpoint = evil:51820\nAllowedIPs", 1))},
		"malformed key":         {body: list(peer("short", "10.0.0.5/32"))},
		"peer without route":    {body: "[Peer]\nPublicKey = " + k1 + "\n\n" + expectedPeersTrailer + "1 peer(s)\n"},
	} {
		applied, _, stderr, err := runAgentWithDump(t, tc.body, "", tc.env...)
		if err == nil || applied != "" {
			t.Errorf("%s: applied=%q err=%v, want a refusal\n%s", name, applied, err, stderr)
		}
	}
}
