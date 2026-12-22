package store

import (
	"fmt"
	"strings"

	"bouncer/detect"
)

// The words an address's history is told in.

// LengthWords says how long a ban lasts: "5 minutes", "1 day", and "for good"
// for 0. An end date picked by hand is rounded.
func LengthWords(secs int64) string {
	n, unit := (secs+30)/60, "minute"
	switch {
	case secs <= 0:
		return "for good"
	case secs%86400 == 0 || secs > 2*86400:
		n, unit = (secs+43200)/86400, "day"
	case secs%3600 == 0 || secs > 2*3600:
		n, unit = (secs+1800)/3600, "hour"
	}
	if n = max(n, 1); n > 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s", n, unit)
}

// overWords says that a ban of so many seconds was over.
func overWords(secs int64) string {
	l := LengthWords(max(secs, 1))
	if one, ok := strings.CutPrefix(l, "1 "); ok {
		return "the " + one + " was over"
	}
	return "the " + l + " were over"
}

// Nth: 1st, 2nd, 3rd, 4th.
func Nth(n int) string {
	if t := n % 100; t < 11 || t > 13 {
		switch n % 10 {
		case 1:
			return fmt.Sprintf("%dst", n)
		case 2:
			return fmt.Sprintf("%dnd", n)
		case 3:
			return fmt.Sprintf("%drd", n)
		}
	}
	return fmt.Sprintf("%dth", n)
}

// words says how long a new ban lasts, and which time it is. waiting: one
// of an address that waits for you in Review.
func (b *Ban) words(waiting bool) string {
	secs := int64(0)
	if b.Expires != nil {
		secs = max(*b.Expires-b.Created, 1)
	}
	l := LengthWords(secs)
	switch {
	case b.Source == "manual":
	case waiting:
		return l + ", until you decide in Review"
	case b.Step >= len(detect.DefaultUnsureMinutes):
		return Nth(b.Step) + " time or later: " + l
	case b.Step > 0:
		return Nth(b.Step) + " time: " + l
	case b.Strikes > 0:
		return "certain evidence, " + Nth(b.Strikes) + " time: " + l
	}
	return l
}

// by says who made a ban.
func (b *Ban) by() string {
	if b.By == "" && b.Source == "manual" {
		return byYou
	}
	if b.By == "" {
		return byBouncer
	}
	return b.By
}
