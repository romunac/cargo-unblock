package store

import (
	"reflect"
	"testing"
)

func TestHostsWithMostVulnerabilitiesComeFirst(t *testing.T) {
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	finding := func(verdict Verdict, crate, kind string, ids ...string) Finding {
		f := Finding{Verdict: verdict, Vulnerable: Crate{Name: crate, Version: "1.0.0"}}
		for _, id := range ids {
			f.Advisories = append(f.Advisories, AdvisoryHit{ID: id, Kind: kind})
		}
		return f
	}
	findings := map[string][]Finding{
		"notices": {finding(Update, "a", "unmaintained", "R1", "R2", "R3")},
		"one":     {finding(Edit, "b", "vulnerability", "R4")},
		// Two chains to one package with different answers, and one fix that is not possible yet.
		"two":  {finding(Blocked, "c", "vulnerability", "R5", "R6"), finding(Update, "c", "vulnerability", "R5", "R6"), finding(NoFix, "a", "unsound", "R1")},
		"same": {finding(Edit, "b", "vulnerability", "R4")},
	}
	var hosts []Host
	for id := range findings {
		hosts = append(hosts, Host{ID: id, Name: id, Health: "healthy", Mapped: true})
	}
	// An incident of a host that was added after the hosts were read is ignored.
	if err := db.AddHosts(hosts, []Incident{{HostID: "unknown"}}); err != nil {
		t.Fatal(err)
	}
	for id, f := range findings {
		if err := db.AddHostFindings(id, f); err != nil {
			t.Fatal(err)
		}
	}
	order, err := db.HostOrder()
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, h := range order {
		got = append(got, string(h.Group)+" "+h.ID+": "+h.Found)
	}
	want := []string{
		"update two: UPDATE c 1.0.0, BLOCKED c 1.0.0, NO FIX a 1.0.0",
		"update one: EDIT b 1.0.0",
		"update same: EDIT b 1.0.0",
		"update notices: UPDATE a 1.0.0",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
