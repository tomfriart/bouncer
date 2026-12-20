package modes

import "testing"

func TestStrictest(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{
		{[]string{Enforce, Enforce, Enforce}, Enforce},
		{[]string{"", "", ""}, Enforce}, // no row: enforce
		{[]string{Enforce, Watch, Enforce}, Watch},
		{[]string{Enforce, "", Watch}, Watch},
		{[]string{Off, Enforce, Watch}, Off},
		{[]string{Watch, Off, Enforce}, Off},
		{[]string{Watch, Watch, Off}, Off},
		{nil, Enforce},
	} {
		if got := Strictest(c.in...); got != c.want {
			t.Errorf("Strictest(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestValid(t *testing.T) {
	for _, m := range []string{Off, Watch, Enforce} {
		if !Valid(m) {
			t.Errorf("%q not valid", m)
		}
	}
	for _, m := range []string{"", "on", "dry", "OFF"} {
		if Valid(m) {
			t.Errorf("%q valid", m)
		}
	}
}
