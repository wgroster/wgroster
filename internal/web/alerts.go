package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/wgroster/wgroster/internal/store"
)

// alertPayload is POSTed to the configured webhook on a state transition.
type alertPayload struct {
	Endpoint string `json:"endpoint,omitempty"`
	User     string `json:"user,omitempty"`    // set for user-scoped alerts (orphan)
	Machine  string `json:"machine,omitempty"` // set for machine-scoped alerts (dormant, pending)
	Type     string `json:"type"`              // stale | missing | unlinked | unexpected | mismatch | orphan | dormant | pending
	Status   string `json:"status"`            // firing | resolved
	Detail   string `json:"detail"`
	Time     string `json:"time"`
}

// RunAlerts periodically evaluates endpoint health and POSTs the webhook on
// transitions. It returns immediately if no webhook is configured. Cancel ctx
// to stop. Tracking-only: it never contacts the concentrators.
func (s *Server) RunAlerts(ctx context.Context) {
	if s.cfg.AlertWebhookURL == "" {
		return
	}
	firing := map[alertKey]string{} // alert -> detail while it is firing
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for {
		s.evalAlerts(ctx, firing)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// alertKey identifies one alert: a condition type on a given endpoint.
type alertKey struct {
	endpoint string
	typ      string // stale | missing | unlinked | unexpected | mismatch | orphan | dormant | pending
	user     string // set instead of endpoint for user-scoped alerts (orphan)
	machine  string // set instead of endpoint for machine-scoped alerts (dormant, pending)
}

func (s *Server) evalAlerts(ctx context.Context, firing map[alertKey]string) {
	statuses, err := s.status()
	if err != nil {
		log.Printf("alerts: %v", err)
		return
	}
	// Bail out rather than evaluate without the machines: an empty list would
	// read as "every pending machine was handled" and resolve their alerts.
	machines, err := s.store.ListMachines()
	if err != nil {
		log.Printf("alerts: %v", err)
		return
	}

	current := map[alertKey]string{}
	add := func(name, typ, detail string) { current[alertKey{endpoint: name, typ: typ}] = detail }
	for _, es := range statuses {
		if es.HasReport && !es.ReportFresh {
			add(es.E.Name, "stale", fmt.Sprintf("no report for %s", ago(es.LastReport)))
		}
		if es.Missing > 0 {
			add(es.E.Name, "missing", fmt.Sprintf("%d peer(s) missing on hub", es.Missing))
		}
		if es.Unlinked > 0 {
			add(es.E.Name, "unlinked", fmt.Sprintf("%d peer(s) known to the portal but not active here", es.Unlinked))
		}
		if es.Extra > 0 {
			add(es.E.Name, "unexpected", fmt.Sprintf("%d peer(s) with an unknown public key", es.Extra))
		}
		n := 0
		for _, p := range es.Peers {
			if p.AddrMismatch {
				n++
			}
		}
		if n > 0 {
			add(es.E.Name, "mismatch", fmt.Sprintf("%d peer(s) with AllowedIPs mismatch", n))
		}
	}

	// One alert per machine awaiting approval, so the admins learn about it
	// without watching the machines page; it resolves once the machine is
	// approved, deleted or expired. A machine sent back for review after a key
	// change fires again, which is the point.
	review := ""
	if base := strings.TrimRight(s.cfg.BaseURL, "/"); base != "" {
		review = " — review at " + base + "/admin/machines"
	}
	for _, m := range machines {
		if m.Status == store.StatusPending {
			current[alertKey{typ: "pending", machine: machineRef(m)}] = fmt.Sprintf(
				"machine %q of %q is awaiting approval%s", m.Name, m.OwnerUID, review)
		}
	}

	// Newly firing.
	for key, detail := range current {
		if _, was := firing[key]; !was {
			s.postAlert(ctx, key, "firing", detail)
		}
		firing[key] = detail
	}
	// Resolved.
	for key := range firing {
		if _, still := current[key]; !still {
			s.postAlert(ctx, key, "resolved", "")
			delete(firing, key)
		}
	}
}

func (s *Server) postAlert(ctx context.Context, key alertKey, status, detail string) {
	// Callers outside RunAlerts (the offboarding sweep) reach this without
	// having checked that a webhook is configured.
	if s.cfg.AlertWebhookURL == "" {
		return
	}
	body, _ := json.Marshal(alertPayload{
		Endpoint: key.endpoint, User: key.user, Machine: key.machine,
		Type: key.typ, Status: status, Detail: detail,
		Time: time.Now().Format(time.RFC3339),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.AlertWebhookURL, bytes.NewReader(body))
	if err != nil {
		log.Printf("alert webhook: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("alert webhook: %v", err)
		return
	}
	resp.Body.Close()
}
