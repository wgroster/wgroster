package web

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wgroster/wgroster/internal/store"
	"github.com/wgroster/wgroster/internal/wg"
)

// machineView decorates a machine with its endpoints and live status.
type machineView struct {
	M             *store.Machine
	Endpoints     []*store.Endpoint
	Online        bool
	LastHandshake time.Time
	// MissingPSK counts the machine's endpoints whose link has no preshared key
	// yet, when the portal can generate them: the config can be updated.
	MissingPSK int
}

// machineConfigView is what the machine configuration page renders.
type machineConfigView struct {
	Machine *store.Machine
	// Config is the client config, empty when require_psk withholds it.
	Config  string
	Foreign bool // an administrator viewing someone else's machine
	// PSKEnabled: the portal can generate preshared keys. MissingPSK counts the
	// endpoints without one, LinkN all of them. Updated: the keys were just
	// generated, so the page insists on importing the config now.
	PSKEnabled bool
	MissingPSK int
	LinkN      int
	Updated    bool
	CSRF       string
}

// dashboardView is what both the dashboard page and its htmx fragment render.
// The CSRF token travels with it because the fragment has no page envelope.
type dashboardView struct {
	Machines []machineView
	CSRF     string
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	view, err := s.buildDashboard(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.render(w, r, "dashboard", "My machines", "dashboard", view)
}

// handleDashboardList serves just the machine list, which the page polls every
// 20s. Before this existed the poll re-rendered the whole page (layout, forms,
// dialogs) for htmx to keep one div of it.
func (s *Server) handleDashboardList(w http.ResponseWriter, r *http.Request) {
	view, err := s.buildDashboard(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.renderPartial(w, "dashboard_list", view)
}

func (s *Server) buildDashboard(r *http.Request) (dashboardView, error) {
	sess := sessionFrom(r)
	view := dashboardView{CSRF: sess.CSRF}
	machines, err := s.store.ListMachinesByOwner(sess.UID)
	if err != nil {
		return view, err
	}
	// This list auto-refreshes every 20s, so it is built with a fixed number of
	// queries: the endpoint links and last handshakes of the user's machines are
	// fetched in one query each instead of two queries per machine.
	links, err := s.store.EndpointLinks(sess.UID)
	if err != nil {
		return view, err
	}
	peers, err := s.store.LatestPeerByKey(sess.UID)
	if err != nil {
		return view, err
	}
	endpoints, err := s.store.ListEndpoints()
	if err != nil {
		return view, err
	}
	var withPSK map[int64]map[int64]bool
	if s.store.PSKEnabled() {
		if withPSK, err = s.store.PSKLinks(sess.UID); err != nil {
			return view, err
		}
	}
	view.Machines = make([]machineView, 0, len(machines))
	for _, m := range machines {
		mv := machineView{M: m, LastHandshake: peers[m.PublicKey].LastHandshake}
		if mv.LastHandshake.IsZero() {
			mv.LastHandshake = m.LastSeen // no hub carries this peer any more
		}
		mv.Online = online(mv.LastHandshake)
		linked := make(map[int64]bool, len(links[m.ID]))
		for _, id := range links[m.ID] {
			linked[id] = true
		}
		// endpoints is ordered by name, so filtering it keeps that order.
		for _, e := range endpoints {
			if linked[e.ID] {
				mv.Endpoints = append(mv.Endpoints, e)
				if withPSK != nil && !withPSK[m.ID][e.ID] {
					mv.MissingPSK++
				}
			}
		}
		view.Machines = append(view.Machines, mv)
	}
	return view, nil
}

func (s *Server) handleAddMachine(w http.ResponseWriter, r *http.Request) {
	sess := sessionFrom(r)
	name := strings.TrimSpace(r.FormValue("name"))
	pubKey := strings.TrimSpace(r.FormValue("public_key"))

	if !validName(name) {
		redirectMsg(w, r, "/", "err", "Machine name is required: at most 128 characters, no control characters")
		return
	}
	if !validPublicKey(pubKey) {
		redirectMsg(w, r, "/", "err", "Invalid WireGuard public key")
		return
	}

	// Same cap as self-enrollment: a pending machine reserves no address here,
	// but it still lands in the administrators' review queue.
	if s.cfg.MaxPendingPerUser > 0 {
		n, err := s.store.CountPendingByOwner(sess.UID)
		if err != nil {
			s.serverError(w, err)
			return
		}
		if n >= s.cfg.MaxPendingPerUser {
			redirectMsg(w, r, "/", "err", "Too many machines awaiting approval — ask an administrator")
			return
		}
	}

	m := &store.Machine{OwnerUID: sess.UID, OwnerName: sess.Name, Name: name, PublicKey: pubKey,
		Icon: store.NormalizeIcon(r.FormValue("icon"))}
	if err := s.store.CreateMachine(m); err != nil {
		// Most likely a duplicate public key.
		redirectMsg(w, r, "/", "err", "Could not add machine (key already used?)")
		return
	}
	redirectMsg(w, r, "/", "ok", "Machine added — waiting for administrator approval")
}

func (s *Server) handleMachineConfig(w http.ResponseWriter, r *http.Request) {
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
	if m.Status == store.StatusDisabled {
		redirectMsg(w, r, "/", "err", "This machine has been disabled — ask an administrator")
		return
	}
	if m.Status != store.StatusActive {
		redirectMsg(w, r, "/", "err", "This machine is not approved yet")
		return
	}

	eps, err := s.store.EndpointsForMachine(m.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if len(eps) == 0 {
		redirectMsg(w, r, "/", "err", "This machine has no endpoint assigned — ask an administrator")
		return
	}
	psks, err := s.store.MachinePSKs(m.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	missing := missingPSKs(eps, psks)
	// With require_psk no config without a preshared key is produced: the
	// concentrators no longer carry such a link, so the page offers the update
	// instead of a config that cannot connect.
	conf := ""
	if !s.cfg.RequirePSK || missing == 0 {
		conf = wg.ClientConfig(m, eps, psks)
	}
	noStore(w)

	if r.URL.Query().Get("download") == "1" {
		if conf == "" {
			http.Error(w, "this configuration needs an update: generate it from the machine's configuration page", http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", "attachment; filename=\""+safeFilename(m.Name)+".conf\"")
		w.Write([]byte(conf))
		return
	}

	// An administrator may pull any machine's config (the portal holds no
	// private key, so what it hands out is the template either way). Viewing
	// someone else's machine drops the private-key/QR helpers, which only make
	// sense on the device itself.
	s.render(w, r, "machine_config", "Configuration — "+m.Name, "dashboard", machineConfigView{
		Machine: m, Config: conf, Foreign: m.OwnerUID != sess.UID,
		PSKEnabled: s.store.PSKEnabled(), MissingPSK: missing, LinkN: len(eps),
		Updated: r.URL.Query().Get("updated") == "1", CSRF: sess.CSRF,
	})
}

// handleEditMachine lets a user edit their own machine's name, icon and public
// key.
// Address and endpoints stay admin-controlled and are never touched here.
// Changing the public key sends the machine back to pending (admin re-approval),
// whether it was active or disabled: a disabled machine must not come back into
// service with a key nobody reviewed.
func (s *Server) handleEditMachine(w http.ResponseWriter, r *http.Request) {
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

	name := strings.TrimSpace(r.FormValue("name"))
	pubKey := strings.TrimSpace(r.FormValue("public_key"))
	if !validName(name) {
		redirectMsg(w, r, "/", "err", "Machine name is required: at most 128 characters, no control characters")
		return
	}
	if !validPublicKey(pubKey) {
		redirectMsg(w, r, "/", "err", "Invalid WireGuard public key")
		return
	}

	requeued, err := s.store.UpdateOwnMachine(id, name, pubKey, r.FormValue("icon"))
	if err != nil {
		redirectMsg(w, r, "/", "err", "Could not save (public key already used?)")
		return
	}
	if requeued {
		s.audit(r, "machine.key_change", m.OwnerUID+"/"+name)
		redirectMsg(w, r, "/", "ok", "Public key changed — waiting for administrator re-approval")
		return
	}
	redirectMsg(w, r, "/", "ok", "Machine updated")
}

func (s *Server) handleDeleteMachine(w http.ResponseWriter, r *http.Request) {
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
	if err := s.store.DeleteMachine(id); err != nil {
		s.serverError(w, err)
		return
	}
	s.audit(r, "machine.delete", m.OwnerUID+"/"+m.Name)
	redirectMsg(w, r, "/", "ok", "Machine deleted")
}

func redirectMsg(w http.ResponseWriter, r *http.Request, path, key, msg string) {
	http.Redirect(w, r, path+"?"+key+"="+url.QueryEscape(msg), http.StatusSeeOther)
}

func safeFilename(name string) string {
	var b strings.Builder
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			b.WriteRune(c)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "wg"
	}
	return b.String()
}
