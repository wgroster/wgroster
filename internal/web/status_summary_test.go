package web

import "testing"

// TestSummarizeMachinesVersusTunnels: a machine linked to several endpoints
// is one machine but one tunnel per endpoint. It counts as connected when any
// of its tunnels is up; peers the portal does not expect on an endpoint
// (unlinked, extra) are neither machines nor tunnels of the summary.
func TestSummarizeMachinesVersusTunnels(t *testing.T) {
	es := []endpointStatus{
		{ReportFresh: true, OnlineN: 2, Missing: 1, Extra: 1, Peers: []peerStatus{
			{PublicKey: "laptop", State: statePeerOnline},
			{PublicKey: "phone", State: statePeerOnline},
			{PublicKey: "server", State: statePeerMissing},
			{PublicKey: "stranger", State: statePeerExtra},
		}},
		{ReportFresh: true, OnlineN: 1, Unlinked: 1, Peers: []peerStatus{
			{PublicKey: "laptop", State: statePeerOnline},  // same machine, second tunnel
			{PublicKey: "server", State: statePeerOffline}, // still not connected anywhere
			{PublicKey: "pending", State: statePeerUnlinked},
		}},
	}
	got := summarize(es)
	if got.OnlineN != 3 || got.TunnelsN != 5 {
		t.Errorf("tunnels: %d/%d up, want 3/5", got.OnlineN, got.TunnelsN)
	}
	if got.ConnectedN != 2 || got.MachinesN != 3 {
		t.Errorf("machines: %d/%d connected, want 2/3 (laptop, phone; not server)", got.ConnectedN, got.MachinesN)
	}
	if got.MissingN != 1 || got.ExtraN != 1 || got.UnlinkedN != 1 || got.ReportingN != 2 {
		t.Errorf("other totals: missing=%d extra=%d unlinked=%d reporting=%d", got.MissingN, got.ExtraN, got.UnlinkedN, got.ReportingN)
	}
}
