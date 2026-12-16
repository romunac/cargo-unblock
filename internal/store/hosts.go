package store

import (
	"database/sql"
	"fmt"
)

// Host is one Servitor host.
type Host struct {
	ID, Name, Health string
	Mapped           bool // its lockfile is known, so it was checked
}

// Incident is one unresolved Servitor incident.
type Incident struct {
	HostID   string
	Critical bool
}

// HostGroup says what to do with a host.
type HostGroup string

const (
	UpdateNow HostGroup = "update"    // a fix can be installed and the host is fine
	Wait      HostGroup = "wait"      // a fix can be installed, but the host has a problem
	Stuck     HostGroup = "stuck"     // it has advisories, and none can be fixed yet
	Clean     HostGroup = "clean"     // no advisories
	Unchecked HostGroup = "unchecked" // its lockfile is not known
)

// HostStatus is a host with everything known about it.
type HostStatus struct {
	Host
	Group     HostGroup
	Incidents int
	Critical  int    // how many of the incidents are critical
	Found     string // such as "UPDATE a 1.0.0, BLOCKED b 2.0.0"
}

// AddHosts stores hosts and their unresolved incidents.
func (s *Store) AddHosts(hosts []Host, incidents []Incident) error {
	return s.inTransaction(func(tx *sql.Tx) error {
		for _, h := range hosts {
			if _, err := tx.Exec(`INSERT INTO host (id, name, health, mapped) VALUES (?, ?, ?, ?)`, h.ID, h.Name, h.Health, h.Mapped); err != nil {
				return fmt.Errorf("store host %s: %w", h.ID, err)
			}
		}
		for _, i := range incidents {
			if _, err := tx.Exec(`INSERT INTO host_incident (host_id, critical) VALUES (?, ?)`, i.HostID, i.Critical); err != nil {
				return fmt.Errorf("store incident of host %s: %w", i.HostID, err)
			}
		}
		return nil
	})
}

// AddHostFindings stores what Explain found in the lockfile a host runs.
func (s *Store) AddHostFindings(hostID string, findings []Finding) error {
	return s.inTransaction(func(tx *sql.Tx) error {
		for _, f := range findings {
			for _, a := range f.Advisories {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO host_finding (host_id, advisory_id, kind, crate, version, verdict) VALUES (?, ?, ?, ?, ?, ?)`,
					hostID, a.ID, a.Kind, f.Vulnerable.Name, f.Vulnerable.Version, f.Verdict); err != nil {
					return fmt.Errorf("store findings of host %s: %w", hostID, err)
				}
			}
		}
		return nil
	})
}

// HostOrder lists the hosts by group, and in each group those with the most
// vulnerabilities first.
func (s *Store) HostOrder() ([]HostStatus, error) {
	return collect(s.db, query("host_order"), func(rows *sql.Rows) (h HostStatus, err error) {
		return h, rows.Scan(&h.ID, &h.Name, &h.Health, &h.Group, &h.Incidents, &h.Critical, &h.Found)
	})
}
