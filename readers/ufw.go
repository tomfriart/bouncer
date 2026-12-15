package readers

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"bouncer/event"
)

// ParseUFW reads one line of UFW's log (/var/log/ufw.log): a new inbound
// connection attempt UFW blocked is a scan event, such as
//
//	… kernel: [UFW BLOCK] IN=eth0 OUT= … SRC=203.0.113.9 DST=… PROTO=TCP SPT=40000 DPT=23 … SYN URGP=0
//
// Only TCP packets with SYN and without ACK count, and UDP: UFW also blocks
// leftover packets of the server's own connections, and counting those would
// ban servers it talks to. Outgoing and forwarded packets don't count.
func ParseUFW(line string, now time.Time) (event.Event, bool) {
	i := strings.Index(line, "[UFW BLOCK] ")
	if i < 0 {
		i = strings.Index(line, "[UFW LIMIT BLOCK] ")
	}
	if i < 0 {
		return event.Event{}, false
	}
	f := map[string]string{}
	flags := map[string]bool{}
	for _, w := range strings.Fields(line[strings.Index(line[i:], "] ")+i+2:]) {
		if k, v, ok := strings.Cut(w, "="); ok {
			if _, seen := f[k]; !seen {
				f[k] = v
			}
		} else {
			flags[w] = true
		}
	}
	if f["IN"] == "" || f["OUT"] != "" { // inbound to this server only
		return event.Event{}, false
	}
	proto := strings.ToLower(f["PROTO"])
	switch {
	case proto == "tcp" && flags["SYN"] && !flags["ACK"]:
	case proto == "udp":
	default:
		return event.Event{}, false
	}
	a, err := netip.ParseAddr(f["SRC"])
	if err != nil {
		return event.Event{}, false
	}
	port, err := strconv.ParseUint(f["DPT"], 10, 16)
	if err != nil || port == 0 {
		return event.Event{}, false
	}
	raw := line
	if len(raw) > 400 {
		raw = raw[:400]
	}
	return event.Event{Time: logTime(line[:i], now), Kind: event.Scan, IP: a.Unmap().String(),
		Detail: fmt.Sprintf("%s/%d", proto, port), Source: "ufw", Raw: event.Clean(raw)}, true
}
