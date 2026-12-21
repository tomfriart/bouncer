package detect

import "net/netip"

// reached is what the rule tests check: one result per address group whose
// evidence reached its count, in the rules' order, as the old rules decided
// (0.25 and before). A protected one carries why.
func reached(in Input) []Decision {
	var out []Decision
	var decided []netip.Prefix
	seen := map[string]bool{}
	for _, s := range Scores(in) {
		if s.Count < s.Need || seen[s.Network] {
			continue
		}
		p, err := ParsePrefix(s.Network)
		if err != nil || covers(decided, p) {
			continue
		}
		seen[s.Network] = true
		why, _ := Protected(s.Network, in.Allow)
		if why == "" {
			decided = append(decided, p)
		}
		out = append(out, Decision{Time: in.Now, Network: s.Network, Rule: s.Rule, Setting: s.Setting, Reason: s.Reason, EvidenceIDs: s.EvidenceIDs, Protected: why})
	}
	return out
}
