package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/wgroster/wgroster/internal/config"
	"github.com/wgroster/wgroster/internal/ipam"
	"github.com/wgroster/wgroster/internal/ldap"
	"github.com/wgroster/wgroster/internal/psk"
	"github.com/wgroster/wgroster/internal/store"
	"github.com/wgroster/wgroster/internal/wg"
)

// pskServer is testServer with preshared keys enabled (and require_psk as
// asked), plus two endpoints with their own upload tokens.
func pskServer(t *testing.T, require bool) (srv *Server, h http.Handler, cookies []*http.Cookie, csrf string, paris, lyon *store.Endpoint) {
	t.Helper()
	srv, h, cookies, csrf = testServer(t)
	c, err := psk.NewCipher(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	srv.store.SetPSKCipher(c)
	srv.cfg.RequirePSK = require
	paris = &store.Endpoint{Name: "paris", PublicKey: key(20), HostPort: "vpn-par:51820", AllowedIPs: "192.168.1.0/24", UploadToken: "tok-paris"}
	lyon = &store.Endpoint{Name: "lyon", PublicKey: key(21), HostPort: "vpn-lyo:51820", AllowedIPs: "192.168.2.0/24", UploadToken: "tok-lyon"}
	for _, e := range []*store.Endpoint{paris, lyon} {
		if err := srv.store.CreateEndpoint(e); err != nil {
			t.Fatal(err)
		}
	}
	return srv, h, cookies, csrf, paris, lyon
}

var pskLine = regexp.MustCompile(`(?m)^PresharedKey = (\S+)$`)

// pskValues returns the PresharedKey values of a config, in order.
func pskValues(conf string) []string {
	var out []string
	for _, m := range pskLine.FindAllStringSubmatch(conf, -1) {
		out = append(out, m[1])
	}
	return out
}

// legacyMachine registers an active machine linked without a preshared key, as
// one approved before keys existed.
func legacyMachine(t *testing.T, srv *Server, owner, name string, k byte, addr string, eps ...int64) *store.Machine {
	t.Helper()
	m := &store.Machine{OwnerUID: owner, Name: name, PublicKey: key(k)}
	if err := srv.store.CreateMachine(m); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.ApproveExistingPeer(m.ID, addr, eps, "admin"); err != nil {
		t.Fatal(err)
	}
	return m
}

// apiGet calls the machine-to-machine API with a bearer token.
func apiGet(h http.Handler, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestPSKIsWrittenOnBothSidesOfEachLink(t *testing.T) {
	srv, h, cookies, csrf, paris, lyon := pskServer(t, false)

	// A new machine on two endpoints: created by an administrator, it gets a
	// key per link from the start.
	w := do(t, h, "POST", "/admin/machines", cookies, url.Values{
		"csrf": {csrf}, "owner_uid": {"alice"}, "name": {"laptop"}, "public_key": {key(1)},
		"address": {"10.0.0.5"}, "endpoint_ids": {fmt.Sprint(paris.ID), fmt.Sprint(lyon.ID)},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("create machine: %d %s", w.Code, w.Body)
	}
	laptop, err := srv.store.MachineByPublicKey(key(1))
	if err != nil {
		t.Fatal(err)
	}
	legacy := legacyMachine(t, srv, "bob", "old-phone", 2, "10.0.0.6", paris.ID)

	keys, err := srv.store.MachinePSKs(laptop.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !psk.Valid(keys[paris.ID]) || !psk.Valid(keys[lyon.ID]) || keys[paris.ID] == keys[lyon.ID] {
		t.Fatal("want two distinct valid keys, one per link")
	}

	// Machine side: one key per [Peer], each the key of that link.
	w = do(t, h, "GET", fmt.Sprintf("/machines/%d/config?download=1", laptop.ID), cookies, nil)
	if w.Code != 200 {
		t.Fatalf("client config: %d", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Error("a config carrying preshared keys may be cached")
	}
	// Endpoints are listed by name: lyon, then paris.
	if got := pskValues(w.Body.String()); len(got) != 2 || got[0] != keys[lyon.ID] || got[1] != keys[paris.ID] {
		t.Errorf("client config keys = %v, want [lyon paris]\n%s", len(got), w.Body)
	}
	w = do(t, h, "GET", fmt.Sprintf("/machines/%d/config?download=1", legacy.ID), cookies, nil)
	if strings.Contains(w.Body.String(), "PresharedKey") {
		t.Errorf("a link without a key got a PresharedKey line:\n%s", w.Body)
	}

	// Concentrator side, three ways: admin download, token config, peer list.
	sides := map[string]*httptest.ResponseRecorder{
		"admin wg0.conf": do(t, h, "GET", fmt.Sprintf("/admin/endpoints/%d/config", paris.ID), cookies, nil),
		"api config":     apiGet(h, fmt.Sprintf("/api/endpoints/%d/config", paris.ID), paris.UploadToken),
		"expected-peers": apiGet(h, fmt.Sprintf("/api/endpoints/%d/expected-peers?format=wg", paris.ID), paris.UploadToken),
	}
	for name, w := range sides {
		if w.Code != 200 {
			t.Fatalf("%s: %d", name, w.Code)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: may be cached", name)
		}
		// laptop has the paris key, old-phone none: exactly one line.
		if got := pskValues(w.Body.String()); len(got) != 1 || got[0] != keys[paris.ID] {
			t.Errorf("%s: keys %d, want only laptop's paris key\n%s", name, len(got), w.Body)
		}
	}

	// The list mixes a peer with and one without a key: the trailer still
	// counts both, and the agent applies it as is.
	list := sides["expected-peers"].Body.String()
	if !strings.HasSuffix(list, expectedPeersTrailer+"2 peer(s)\n") {
		t.Fatalf("trailer does not count 2 peers:\n%s", list)
	}
	applied, stderr, err := runAgent(t, list)
	if err != nil {
		t.Fatalf("agent refused the mixed list: %v\n%s", err, stderr)
	}
	if applied != list {
		t.Errorf("syncconf got:\n%s\nwant:\n%s", applied, list)
	}

	// JSON carries the key too.
	w = apiGet(h, fmt.Sprintf("/api/endpoints/%d/expected-peers", paris.ID), paris.UploadToken)
	var body struct{ Peers []expectedPeer }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	for _, p := range body.Peers {
		want := ""
		if p.PublicKey == laptop.PublicKey {
			want = keys[paris.ID]
		}
		if p.PresharedKey != want {
			t.Errorf("JSON peer %s: has preshared_key=%v, want %v", p.Name, p.PresharedKey != "", want != "")
		}
	}

	// The list now carries secrets: another endpoint's token, or none, reads
	// nothing of it.
	for _, path := range []string{"expected-peers?format=wg", "expected-peers", "config"} {
		p := fmt.Sprintf("/api/endpoints/%d/%s", paris.ID, path)
		if w := apiGet(h, p, lyon.UploadToken); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), keys[paris.ID]) {
			t.Errorf("%s with lyon's token: %d", path, w.Code)
		}
		if w := apiGet(h, p, ""); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a token: %d", path, w.Code)
		}
	}
}

func TestUpdateMyConfigurationGeneratesAndRotatesKeys(t *testing.T) {
	srv, h, _, _, paris, _ := pskServer(t, false)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	m := legacyMachine(t, srv, "bob", "laptop", 1, "10.0.0.5", paris.ID)
	rec := httptest.NewRecorder()
	bob, _ := srv.sess.Issue(rec, "bob", "Bob", false, false)
	bobCookies := rec.Result().Cookies()
	cfgPath := fmt.Sprintf("/machines/%d/config", m.ID)
	pskPath := fmt.Sprintf("/machines/%d/psk", m.ID)

	// Before: the config has no key, and the page offers the update.
	w := do(t, h, "GET", cfgPath, bobCookies, nil)
	if !strings.Contains(w.Body.String(), "Update my configuration") || strings.Contains(w.Body.String(), "PresharedKey") {
		t.Fatalf("before the update: want the offer and no key\n%s", w.Body)
	}
	if w := do(t, h, "GET", "/machines/list", bobCookies, nil); !strings.Contains(w.Body.String(), "Configuration update available") {
		t.Error("the dashboard does not point at the update")
	}

	// Someone else's machine cannot be updated.
	rec = httptest.NewRecorder()
	carol, _ := srv.sess.Issue(rec, "carol", "", false, false)
	if w := do(t, h, "POST", pskPath, rec.Result().Cookies(), url.Values{"csrf": {carol.CSRF}}); w.Code != http.StatusForbidden {
		t.Errorf("another user updated bob's machine: %d", w.Code)
	}
	// Nor without the CSRF token.
	if w := do(t, h, "POST", pskPath, bobCookies, url.Values{}); w.Code != http.StatusForbidden {
		t.Errorf("update without CSRF: %d", w.Code)
	}

	w = do(t, h, "POST", pskPath, bobCookies, url.Values{"csrf": {bob.CSRF}})
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), cfgPath+"?updated=1") {
		t.Fatalf("update: %d → %q", w.Code, w.Header().Get("Location"))
	}
	keys, _ := srv.store.MachinePSKs(m.ID)
	first := keys[paris.ID]
	if !psk.Valid(first) {
		t.Fatal("the update generated no key")
	}

	// The new config is shown at once, with the instruction to import it.
	w = do(t, h, "GET", w.Header().Get("Location"), bobCookies, nil)
	// The page is HTML: a "+" in the key is escaped there.
	if got := pskValues(html.UnescapeString(w.Body.String())); len(got) != 1 || got[0] != first {
		t.Errorf("updated page does not show the new key")
	}
	if !strings.Contains(w.Body.String(), "Import this configuration on laptop now") {
		t.Error("the page does not tell the user to import the config now")
	}
	if got := pskValues(expectedPeersWG(t, srv, paris)); len(got) != 1 || got[0] != first {
		t.Error("the concentrator does not get the same key")
	}

	// Rotation replaces it on both sides.
	if w := do(t, h, "POST", pskPath, bobCookies, url.Values{"csrf": {bob.CSRF}, "rotate": {"1"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("rotate: %d", w.Code)
	}
	keys, _ = srv.store.MachinePSKs(m.ID)
	if keys[paris.ID] == first || !psk.Valid(keys[paris.ID]) {
		t.Fatal("rotation kept the old key")
	}
	if got := pskValues(expectedPeersWG(t, srv, paris)); len(got) != 1 || got[0] != keys[paris.ID] {
		t.Error("the concentrator still gets the old key after rotation")
	}

	// Audited, without the key; and no key in the logs.
	entries, _ := srv.store.ListAudit(10)
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
		if strings.Contains(e.Target, first) || strings.Contains(e.Target, keys[paris.ID]) {
			t.Errorf("audit entry %s holds a key", e.Action)
		}
	}
	if !strings.Contains(strings.Join(actions, ","), "machine.psk_generate") || !strings.Contains(strings.Join(actions, ","), "machine.psk_rotate") {
		t.Errorf("audit actions = %v", actions)
	}
	for _, k := range []string{first, keys[paris.ID]} {
		if strings.Contains(logs.String(), k) {
			t.Error("a preshared key reached the log")
		}
	}
}

func TestRequirePSKProducesNothingWithoutAKey(t *testing.T) {
	srv, h, cookies, _, paris, _ := pskServer(t, true)
	legacy := legacyMachine(t, srv, "bob", "old-phone", 2, "10.0.0.6", paris.ID)
	keyed := &store.Machine{OwnerUID: "alice", Name: "laptop", PublicKey: key(1)}
	if err := srv.store.CreateMachine(keyed); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.ApproveMachine(keyed.ID, "10.0.0.5", []int64{paris.ID}, "admin"); err != nil {
		t.Fatal(err)
	}

	list := expectedPeersWG(t, srv, paris)
	if strings.Contains(list, legacy.PublicKey) || !strings.Contains(list, keyed.PublicKey) {
		t.Errorf("require_psk: the peer without a key is still listed\n%s", list)
	}
	if !strings.HasSuffix(list, expectedPeersTrailer+"1 peer(s)\n") || !strings.Contains(list, "1 peer(s) withheld") {
		t.Errorf("trailer/withheld note wrong:\n%s", list)
	}
	if applied, stderr, err := runAgent(t, list); err != nil || applied != list {
		t.Errorf("agent did not apply the list: %v\n%s", err, stderr)
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"wg0.conf": do(t, h, "GET", fmt.Sprintf("/admin/endpoints/%d/config", paris.ID), cookies, nil),
		"api":      apiGet(h, fmt.Sprintf("/api/endpoints/%d/config", paris.ID), paris.UploadToken),
		"json":     apiGet(h, fmt.Sprintf("/api/endpoints/%d/expected-peers", paris.ID), paris.UploadToken),
		"tsv":      apiGet(h, fmt.Sprintf("/api/endpoints/%d/expected-peers?format=tsv", paris.ID), paris.UploadToken),
	} {
		if strings.Contains(w.Body.String(), legacy.PublicKey) {
			t.Errorf("%s still lists the peer without a key", name)
		}
	}

	// The machine side: no config, only the update.
	if w := do(t, h, "GET", fmt.Sprintf("/machines/%d/config?download=1", legacy.ID), cookies, nil); w.Code != http.StatusConflict {
		t.Errorf("download without a key: %d, want 409", w.Code)
	}
	w := do(t, h, "GET", fmt.Sprintf("/machines/%d/config", legacy.ID), cookies, nil)
	if strings.Contains(w.Body.String(), `id="conf"`) || !strings.Contains(w.Body.String(), "Update configuration") {
		t.Errorf("the page shows a config without a key, or no update\n%s", w.Body)
	}
	// Adopting a peer from the status page gets a key under require_psk: a link
	// without one would be withheld from the hub.
	if err := srv.approveReportedPeer(legacy.ID, "10.0.0.6", []int64{paris.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
}

func TestStatusComparesThePSKWithTheHub(t *testing.T) {
	srv, h, _, _, paris, _ := pskServer(t, false)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	m := &store.Machine{OwnerUID: "alice", Name: "laptop", PublicKey: key(1)}
	if err := srv.store.CreateMachine(m); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.ApproveMachine(m.ID, "10.0.0.5", []int64{paris.ID}, "admin"); err != nil {
		t.Fatal(err)
	}
	keys, _ := srv.store.MachinePSKs(m.ID)
	hubPriv := key(77)

	upload := func(dump string) {
		t.Helper()
		r := httptest.NewRequest("POST", fmt.Sprintf("/api/endpoints/%d/status", paris.ID), strings.NewReader(dump))
		r.Header.Set("Authorization", "Bearer "+paris.UploadToken)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent {
			t.Fatalf("upload: %d", w.Code)
		}
	}
	state := func() (string, int) {
		t.Helper()
		st, err := srv.buildStatus()
		if err != nil {
			t.Fatal(err)
		}
		for _, es := range st {
			if es.E.ID == paris.ID {
				for _, p := range es.Peers {
					if p.PublicKey == m.PublicKey {
						return p.PSK, es.PSKDrift
					}
				}
			}
		}
		t.Fatal("peer not in status")
		return "", 0
	}
	self := hubPriv + "\t" + paris.PublicKey + "\t51820\toff\n"
	peer := func(pskField string) string {
		return m.PublicKey + "\t" + pskField + "\t203.0.113.5:1234\t10.0.0.5/32\t0\t0\t0\t0\n"
	}

	// The agent has not applied the key yet.
	upload(self + peer("(none)"))
	if s, n := state(); s != pskNotApplied || n != 1 {
		t.Errorf("hub without the key: state=%q drift=%d", s, n)
	}
	// An old agent sends the key itself: it counts as present, is not stored.
	upload(self + peer(keys[paris.ID]))
	if s, n := state(); s != pskApplied || n != 0 {
		t.Errorf("hub with the key: state=%q drift=%d", s, n)
	}
	// A current agent masks it.
	upload(peer("(hidden)"))
	if s, _ := state(); s != pskApplied {
		t.Errorf("masked key: state=%q", s)
	}
	// A dump with no peer is logged as a sample: secrets must be redacted.
	upload(self)
	if !strings.Contains(logs.String(), "0 peers parsed") {
		t.Fatalf("the sample was not logged:\n%s", logs.String())
	}
	for name, secret := range map[string]string{"private key": hubPriv, "preshared key": keys[paris.ID]} {
		if strings.Contains(logs.String(), secret) || strings.Contains(logs.String(), secret[:20]) {
			t.Errorf("the hub's %s reached the log", name)
		}
	}
}

func TestAgentUploadMasksSecrets(t *testing.T) {
	const priv = "aPrivKeyaPrivKeyaPrivKeyaPrivKeyaPrivKeyaaa="
	const pskv = "pPSKpPSKpPSKpPSKpPSKpPSKpPSKpPSKpPSKpPSKpP="
	dump := priv + "\tSELFpub\t51820\toff\n" +
		key(1) + "\t" + pskv + "\t203.0.113.5:1234\t10.0.0.5/32\t1700000000\t1\t2\t25\n" +
		key(2) + "\t(none)\t(none)\t10.0.0.6/32\t0\t0\t0\t0\n"
	_, uploaded, stderr, err := runAgentWithDump(t, expectedPeersTrailer+"0 peer(s)\n", dump)
	if err != nil {
		t.Fatalf("agent: %v\n%s", err, stderr)
	}
	if strings.Contains(uploaded, priv) || strings.Contains(uploaded, pskv) {
		t.Fatalf("the agent uploaded a secret:\n%s", uploaded)
	}
	peers := wg.ParseDump(uploaded)
	if len(peers) != 2 || !peers[0].HasPSK || peers[1].HasPSK {
		t.Errorf("masked dump lost the presence flags: %+v", peers)
	}
}

func TestEnrollReturnsTheLinkPSK(t *testing.T) {
	st, _ := store.Open(t.TempDir() + "/test.db")
	defer st.Close()
	c, _ := psk.NewCipher(bytes.Repeat([]byte{3}, 32))
	st.SetPSKCipher(c)
	cfg := &config.Config{
		SessionKey: "0123456789abcdef0123456789abcdef", VPNCIDR: config.CIDRList{"10.0.0.0/16"},
		SelfEnroll: true, SelfEnrollEndpoint: "paris",
	}
	pool, _ := ipam.New(cfg.VPNCIDR...)
	srv, err := New(cfg, st, ldap.New(cfg.LDAP), pool, nil, "dev")
	if err != nil {
		t.Fatal(err)
	}
	ep := &store.Endpoint{Name: "paris", PublicKey: key(2), HostPort: "vpn:51820", UploadToken: "t"}
	if err := st.CreateEndpoint(ep); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	sess, _ := srv.sess.Issue(rec, "bob", "", false, false)
	w := do(t, srv.Handler(), "POST", "/machines/enroll", rec.Result().Cookies(), url.Values{
		"csrf": {sess.CSRF}, "name": {"phone"}, "public_key": {key(1)},
	})
	if w.Code != http.StatusOK {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	var resp enrollResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	m, _ := st.MachineByPublicKey(key(1))
	keys, _ := st.MachinePSKs(m.ID)
	if !psk.Valid(resp.Peer.PresharedKey) || resp.Peer.PresharedKey != keys[ep.ID] {
		t.Error("the enrolled device does not get its link's preshared key")
	}
}
