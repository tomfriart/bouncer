package store019

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"bouncer/services"
)

// ManualServices returns the services added by hand.
func (s *Store) ManualServices() ([]services.Service, error) {
	rows, err := s.db.Query(`SELECT id,name,ports,country,lists FROM services ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []services.Service
	for rows.Next() {
		var id int64
		var sv services.Service
		var ports string
		var country, lists int
		if err := rows.Scan(&id, &sv.Name, &ports, &country, &lists); err != nil {
			return nil, err
		}
		sv.ID, sv.Source = fmt.Sprintf("manual:%d", id), "manual"
		sv.Ports, _ = services.ParsePorts(ports)
		sv.Country, sv.Lists = country == 1, lists == 1
		out = append(out, sv)
	}
	return out, rows.Err()
}

func manualID(id string) (int64, error) {
	n, ok := strings.CutPrefix(id, "manual:")
	if !ok {
		return 0, fmt.Errorf("found services can't be removed; remove the forward instead")
	}
	return strconv.ParseInt(n, 10, 64)
}

// PutService adds a service added by hand (ID empty; the new ID is set) or
// updates one.
func (s *Store) PutService(sv *services.Service) error {
	ps := make([]string, len(sv.Ports))
	for i, p := range sv.Ports {
		ps[i] = p.String()
	}
	ports := strings.Join(ps, ",")
	if sv.ID == "" {
		res, err := s.db.Exec(`INSERT INTO services(name,ports,country,lists) VALUES(?,?,?,?)`, sv.Name, ports, b2i(sv.Country), b2i(sv.Lists))
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		sv.ID, sv.Source = fmt.Sprintf("manual:%d", id), "manual"
		return nil
	}
	id, err := manualID(sv.ID)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE services SET name=?,ports=?,country=?,lists=? WHERE id=?`, sv.Name, ports, b2i(sv.Country), b2i(sv.Lists), id)
	return err
}

// DeleteService removes a service added by hand.
func (s *Store) DeleteService(id string) error {
	n, err := manualID(id)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`DELETE FROM services WHERE id=?`, n)
	return err
}

func (s *Store) getJSON(key string, v any) error {
	raw, err := s.Get(key)
	if err != nil || raw == "" {
		return err
	}
	return json.Unmarshal([]byte(raw), v)
}

func (s *Store) putJSON(key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Put(key, string(b))
}

// PortPrefs returns the owner's choices for found ports, by port ("25/tcp").
func (s *Store) PortPrefs() (map[string]services.Pref, error) {
	out := map[string]services.Pref{}
	return out, s.getJSON("portprefs", &out)
}

func (s *Store) SavePortPrefs(p map[string]services.Pref) error { return s.putJSON("portprefs", p) }

// PortSeen returns when each found port was last seen.
func (s *Store) PortSeen() (map[string]services.Seen, error) {
	out := map[string]services.Seen{}
	return out, s.getJSON("portseen", &out)
}

func (s *Store) SavePortSeen(p map[string]services.Seen) error { return s.putJSON("portseen", p) }

// PortOff returns the owner's bouncer switches per port ("443/tcp").
func (s *Store) PortOff() (map[string]services.Off, error) {
	out := map[string]services.Off{}
	return out, s.getJSON("portoff", &out)
}

func (s *Store) SavePortOff(p map[string]services.Off) error { return s.putJSON("portoff", p) }
