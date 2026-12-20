// Package modes holds the one switch bouncer has everywhere: Off, Watch or
// Enforce, set for everything, a service's port or a rule. The strictest
// along the chain applies.
package modes

const (
	Off     = "off"     // nothing is judged or dropped
	Watch   = "watch"   // judged and shown as "would ban"; nothing is dropped
	Enforce = "enforce" // banned
	All     = "all"     // the scope of everything
)

var rank = map[string]int{Enforce: 0, Watch: 1, Off: 2}

// Valid says whether m is one of the three modes.
func Valid(m string) bool {
	_, ok := rank[m]
	return ok
}

// Strictest returns the strictest of the modes; "" counts as Enforce.
func Strictest(ms ...string) string {
	out := Enforce
	for _, m := range ms {
		if rank[m] > rank[out] {
			out = m
		}
	}
	return out
}
