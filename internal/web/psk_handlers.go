package web

import (
	"fmt"
	"net/http"
	"net/url"

	"github.com/wgroster/wgroster/internal/store"
)

// noStore marks a response that carries preshared keys: no browser or proxy
// cache may keep a copy.
func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
}

// concentratorPeers returns the machines an endpoint must carry and their
// preshared keys on it (keyed by machine id). With require_psk, a machine whose
// link has no key is withheld — no expected peer without a key is produced —
// and counted in withheld.
func (s *Server) concentratorPeers(e *store.Endpoint) (machines []*store.Machine, psks map[int64]string, withheld int, err error) {
	all, err := s.store.ActiveMachinesForEndpoint(e.ID)
	if err != nil {
		return nil, nil, 0, err
	}
	psks, err = s.store.EndpointPSKs(e.ID)
	if err != nil {
		return nil, nil, 0, err
	}
	if !s.cfg.RequirePSK {
		return all, psks, 0, nil
	}
	machines = make([]*store.Machine, 0, len(all))
	for _, m := range all {
		if psks[m.ID] == "" {
			withheld++
			continue
		}
		machines = append(machines, m)
	}
	return machines, psks, withheld, nil
}

// missingPSKs counts the endpoints of a machine whose link has no preshared key.
func missingPSKs(eps []*store.Endpoint, psks map[int64]string) int {
	n := 0
	for _, e := range eps {
		if psks[e.ID] == "" {
			n++
		}
	}
	return n
}

// handleMachinePSK is the "Update my configuration" action (and, with
// rotate=1, the rotation of every key): it gives the machine's links preshared
// keys, then shows the new config at once. From the agents' next run the
// concentrators expect the new keys, so the device must import that config
// now; the page says so. The owner or an administrator may run it.
func (s *Server) handleMachinePSK(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	id, err := pathID(r)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	m, err := s.store.GetMachine(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if m.OwnerUID != sess.UID && !sess.Admin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	back := "/"
	if m.OwnerUID != sess.UID {
		back = "/admin/machines"
	}
	if !s.store.PSKEnabled() {
		redirectMsg(w, r, back, "err", "Preshared keys are not enabled on this portal")
		return
	}
	if m.Status != store.StatusActive {
		redirectMsg(w, r, back, "err", "Only an active machine has a configuration to update")
		return
	}

	rotate := r.FormValue("rotate") == "1"
	n, err := s.store.GenerateMachinePSKs(id, rotate)
	if err != nil {
		s.serverError(w, err)
		return
	}
	cfgURL := fmt.Sprintf("/machines/%d/config", id)
	if n == 0 {
		redirectMsg(w, r, cfgURL, "ok", "This configuration already has a preshared key for every endpoint")
		return
	}
	action := "machine.psk_generate"
	if rotate {
		action = "machine.psk_rotate"
	}
	// The audit names the machine and how many links changed — never a key.
	s.audit(r, action, fmt.Sprintf("%s/%s (%d link(s))", m.OwnerUID, m.Name, n))
	http.Redirect(w, r, cfgURL+"?updated=1&ok="+url.QueryEscape("New configuration generated"), http.StatusSeeOther)
}
