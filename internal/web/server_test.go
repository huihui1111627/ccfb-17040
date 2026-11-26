package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"hostsim/internal/run"
)

func server(t *testing.T) (*httptest.Server, *run.Output) {
	t.Helper()
	out, err := run.Execute(run.Config{Seed: 7})
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(New(out).Handler())
	return s, out
}

func TestIndexServesHTML(t *testing.T) {
	s, _ := server(t)
	defer s.Close()
	resp, err := http.Get(s.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	buf := make([]byte, 400)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])
	if !strings.Contains(body, "<!doctype html>") || !strings.Contains(body, "Disk") {
		t.Fatalf("unexpected index body: %q", body)
	}
}

func TestStateEndpoint(t *testing.T) {
	s, out := server(t)
	defer s.Close()
	resp, err := http.Get(s.URL + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st stateJSON
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if len(st.Machines) != len(out.Fleet.MachineIDs()) {
		t.Errorf("state has %d machines, want %d", len(st.Machines), len(out.Fleet.MachineIDs()))
	}
	if st.DeletedTotal <= 0 {
		t.Errorf("deleted total %d, want > 0", st.DeletedTotal)
	}
	if len(st.Findings) == 0 {
		t.Error("no findings in state")
	}
}

func TestMachineEndpointHasComponents(t *testing.T) {
	s, _ := server(t)
	defer s.Close()
	resp, err := http.Get(s.URL + "/api/machine/app-01")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var d machineDetail
	if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
		t.Fatal(err)
	}
	if len(d.Deleted) == 0 {
		t.Error("app-01 should have a deleted-but-open file")
	}
	var hasDeletedComp bool
	for _, c := range d.Components {
		if c.Kind == "deleted-open" && c.Bytes > 0 {
			hasDeletedComp = true
		}
	}
	if !hasDeletedComp {
		t.Errorf("no deleted-open gap component: %+v", d.Components)
	}
	if len(d.Findings) == 0 {
		t.Error("app-01 should have findings")
	}
}

func TestExecuteEndpoint(t *testing.T) {
	s, out := server(t)
	defer s.Close()
	// Find a truncate action to run.
	var id string
	for _, a := range out.Plan.Actions {
		if a.Kind == "truncate-deleted" {
			id = a.ID
			break
		}
	}
	if id == "" {
		t.Skip("no truncate action in this run")
	}
	body := strings.NewReader(`{"ids":["` + id + `"]}`)
	resp, err := http.Post(s.URL+"/api/execute", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var res struct {
		Results []struct {
			Kind   string `json:"kind"`
			Actual int64  `json:"actual_bytes"`
			Ran    bool   `json:"ran"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 1 || !res.Results[0].Ran {
		t.Fatalf("execute did not run: %+v", res)
	}
	if res.Results[0].Actual <= 0 {
		t.Errorf("execute freed %d bytes", res.Results[0].Actual)
	}
}
