package services

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Forward is a DNAT destination and the ports forwarded to it.
type Forward struct {
	Dest  string
	Ports []Port
}

// ParseNAT reads `nft -j list table ip nat` and `ip6 nat` output and returns
// the ports forwarded by DNAT rules that match a tcp or udp destination port,
// grouped by destination. Empty input (a table that doesn't exist) is skipped.
func ParseNAT(tables ...[]byte) ([]Forward, error) {
	byDest := map[string][]Port{}
	for _, t := range tables {
		if len(t) == 0 {
			continue
		}
		var doc struct {
			Nftables []map[string]json.RawMessage `json:"nftables"`
		}
		if err := json.Unmarshal(t, &doc); err != nil {
			return nil, fmt.Errorf("reading the NAT rules: %w", err)
		}
		for _, obj := range doc.Nftables {
			raw, ok := obj["rule"]
			if !ok {
				continue
			}
			var rule struct {
				Chain string                       `json:"chain"`
				Expr  []map[string]json.RawMessage `json:"expr"`
			}
			if json.Unmarshal(raw, &rule) != nil {
				continue
			}
			dest, ports := ruleForward(rule.Expr)
			if dest == xtDNAT { // iptables-nft: nft shows no destination
				dest = "firewall"
				if rule.Chain == "DOCKER" {
					dest = "docker"
				}
			}
			if dest == "" || len(ports) == 0 {
				continue
			}
			for _, p := range ports {
				if !containsPort(byDest[dest], p) {
					byDest[dest] = append(byDest[dest], p)
				}
			}
		}
	}
	var out []Forward
	for d, ps := range byDest {
		sortPorts(ps)
		out = append(out, Forward{Dest: d, Ports: ps})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dest < out[j].Dest })
	return out, nil
}

func containsPort(ps []Port, p Port) bool {
	for _, x := range ps {
		if x == p {
			return true
		}
	}
	return false
}

// xtDNAT stands for the destination of a DNAT rule written by iptables-nft (UFW,
// Docker): nft shows it as `xt target "DNAT"`, without the address.
const xtDNAT = "\x00xt"

// ruleForward returns a rule's DNAT address (xtDNAT when it isn't shown) and the
// destination ports it matches.
func ruleForward(expr []map[string]json.RawMessage) (string, []Port) {
	var dest string
	var ports []Port
	l4 := "" // from "meta l4proto tcp", for "th dport"
	for _, e := range expr {
		if raw, ok := e["xt"]; ok {
			var x struct{ Type, Name string }
			if json.Unmarshal(raw, &x) == nil && x.Type == "target" && strings.EqualFold(x.Name, "DNAT") && dest == "" {
				dest = xtDNAT
			}
			continue
		}
		if raw, ok := e["dnat"]; ok {
			var d struct {
				Addr json.RawMessage `json:"addr"`
			}
			var s string
			if json.Unmarshal(raw, &d) == nil && json.Unmarshal(d.Addr, &s) == nil {
				if a, err := netip.ParseAddr(s); err == nil {
					dest = a.Unmap().String()
				}
			}
			continue
		}
		raw, ok := e["match"]
		if !ok {
			continue
		}
		var m struct {
			Op   string `json:"op"`
			Left struct {
				Payload *struct{ Protocol, Field string } `json:"payload"`
				Meta    *struct{ Key string }             `json:"meta"`
			} `json:"left"`
			Right json.RawMessage `json:"right"`
		}
		if json.Unmarshal(raw, &m) != nil || (m.Op != "==" && m.Op != "in") {
			continue
		}
		if m.Left.Meta != nil && m.Left.Meta.Key == "l4proto" {
			json.Unmarshal(m.Right, &l4)
			continue
		}
		pl := m.Left.Payload
		if pl == nil || pl.Field != "dport" {
			continue
		}
		proto := pl.Protocol
		if proto == "th" {
			proto = l4
		}
		if proto != "tcp" && proto != "udp" {
			continue
		}
		ports = append(ports, rightPorts(proto, m.Right)...)
	}
	return dest, ports
}

// rightPorts reads a match's right side: 25, {"set": [25, {"range": [..]}]} or {"range": [a, b]}.
func rightPorts(proto string, raw json.RawMessage) []Port {
	var n uint16
	if json.Unmarshal(raw, &n) == nil {
		if n == 0 {
			return nil
		}
		return []Port{{proto, n, n}}
	}
	var r struct {
		Set   []json.RawMessage `json:"set"`
		Range []uint16          `json:"range"`
	}
	if json.Unmarshal(raw, &r) != nil {
		return nil
	}
	if len(r.Range) == 2 && r.Range[0] > 0 && r.Range[0] <= r.Range[1] {
		return []Port{{proto, r.Range[0], r.Range[1]}}
	}
	var out []Port
	for _, x := range r.Set {
		out = append(out, rightPorts(proto, x)...)
	}
	return out
}

// CountNATRules counts the rules in `nft -j list table` output, for the page's
// "what was read" line; unreadable output counts 0.
func CountNATRules(tables ...[]byte) int {
	n := 0
	for _, t := range tables {
		var doc struct {
			Nftables []map[string]json.RawMessage `json:"nftables"`
		}
		if json.Unmarshal(t, &doc) != nil {
			continue
		}
		for _, obj := range doc.Nftables {
			if _, ok := obj["rule"]; ok {
				n++
			}
		}
	}
	return n
}
