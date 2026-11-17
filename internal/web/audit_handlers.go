package web

import (
	"encoding/csv"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/wgroster/wgroster/internal/store"
)

// auditLimits are the row counts offered on the audit page. The first is the
// default; anything else in ?limit= falls back to it, so the query never turns
// into an unbounded scan.
var auditLimits = []int{300, 1000, 5000}

// auditExportMax caps a CSV export. The export is buffered before it is
// written, because the store has a single connection that a slow client must
// not hold while rows are streamed.
const auditExportMax = 100000

// auditQueryMax caps the length of the free-text search.
const auditQueryMax = 200

// auditDateLayout is the format of the from/to filters (an HTML date input).
const auditDateLayout = "2006-01-02"

// auditLimit maps a ?limit= value to one of auditLimits, falling back to the
// default for anything unrecognised.
func auditLimit(raw string) int {
	if v, err := strconv.Atoi(raw); err == nil {
		for _, allowed := range auditLimits {
			if v == allowed {
				return v
			}
		}
	}
	return auditLimits[0]
}

// auditForm is the audit filter as typed, echoed back into the form.
type auditForm struct {
	Q, Actor, Action, From, To string
}

// params returns the non-empty filters as URL query parameters.
func (f auditForm) params() url.Values {
	v := url.Values{}
	for k, val := range map[string]string{"q": f.Q, "actor": f.Actor, "action": f.Action, "from": f.From, "to": f.To} {
		if val != "" {
			v.Set(k, val)
		}
	}
	return v
}

// parseAuditFilter reads the audit filters from a query string. Dates are whole
// days in the server's time zone and both ends are inclusive; an unparsable
// date is dropped (and not echoed back) rather than rejected.
func parseAuditFilter(q url.Values) (store.AuditFilter, auditForm) {
	form := auditForm{
		Q:      strings.TrimSpace(q.Get("q")),
		Actor:  q.Get("actor"),
		Action: q.Get("action"),
	}
	if len(form.Q) > auditQueryMax {
		form.Q = strings.ToValidUTF8(form.Q[:auditQueryMax], "")
	}
	f := store.AuditFilter{Query: form.Q, Actor: form.Actor, Action: form.Action}
	if d, err := time.ParseInLocation(auditDateLayout, q.Get("from"), time.Local); err == nil {
		f.Since, form.From = d, q.Get("from")
	}
	if d, err := time.ParseInLocation(auditDateLayout, q.Get("to"), time.Local); err == nil {
		f.Until, form.To = d.AddDate(0, 0, 1), q.Get("to")
	}
	return f, form
}

// auditPage is the data of the admin_audit template.
type auditPage struct {
	Entries   []store.AuditEntry
	Form      auditForm
	Filtered  bool     // some filter is active
	Actors    []string // choices for the actor filter
	Actions   []string // choices for the action filter
	Limit     int
	Limits    []int
	Truncated bool // the page holds Limit entries, so older matches are not shown
	ExportURL string
	ExportMax int
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	limit := auditLimit(r.URL.Query().Get("limit"))
	filter, form := parseAuditFilter(r.URL.Query())
	entries, err := s.store.FindAudit(filter, limit)
	if err != nil {
		s.serverError(w, err)
		return
	}
	actors, err := s.store.AuditActors()
	if err != nil {
		s.serverError(w, err)
		return
	}
	actions, err := s.store.AuditActions()
	if err != nil {
		s.serverError(w, err)
		return
	}
	exportURL := "/admin/audit.csv"
	if p := form.params(); len(p) > 0 {
		exportURL += "?" + p.Encode()
	}
	s.render(w, r, "admin_audit", "Audit log", "audit", auditPage{
		Entries: entries, Form: form, Filtered: !filter.IsZero(),
		Actors: actors, Actions: actions,
		Limit: limit, Limits: auditLimits, Truncated: len(entries) == limit,
		ExportURL: exportURL, ExportMax: auditExportMax,
	})
}

// handleAdminAuditCSV exports the audit entries matching the page's filters,
// newest first, as CSV.
func (s *Server) handleAdminAuditCSV(w http.ResponseWriter, r *http.Request) {
	filter, _ := parseAuditFilter(r.URL.Query())
	entries, err := s.store.FindAudit(filter, auditExportMax)
	if err != nil {
		s.serverError(w, err)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition",
		`attachment; filename="wgroster-audit-`+time.Now().Format("20060102-150405")+`.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "time", "actor", "action", "target"})
	for _, e := range entries {
		_ = cw.Write([]string{
			strconv.FormatInt(e.ID, 10), e.TS.Format(time.RFC3339),
			csvCell(e.Actor), csvCell(e.Action), csvCell(e.Target),
		})
	}
	cw.Flush()
}

// csvCell defuses spreadsheet formula injection: targets carry user-chosen
// names (a machine called "=HYPERLINK(...)"), and a spreadsheet would evaluate
// a cell starting with one of these characters. A leading quote makes it text.
func csvCell(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}
