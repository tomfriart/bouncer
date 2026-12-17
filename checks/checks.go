// Package checks tells whether the programs that write bouncer's logs run,
// without writing a line into those logs.
package checks

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"bouncer/services"
)

// Listens: something on the host listens on the port. It reads the host's
// socket table (/proc/net) and connects to nothing, so sshd logs nothing.
func Listens(listening func() ([]services.Port, error), proto string, port uint16) func(context.Context) error {
	return func(context.Context) error {
		ps, err := listening()
		if err != nil {
			return fmt.Errorf("can't read the listening ports: %v", err)
		}
		for _, p := range ps {
			if p.Contains(proto, port) {
				return nil
			}
		}
		return fmt.Errorf("nothing listens on %d/%s", port, proto)
	}
}

// TLS: a TLS handshake at addr succeeds. No HTTP request is sent, so the
// check leaves no line in the access log.
func TLS(addr string) func(context.Context) error {
	return func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} // only "does it answer", never trusted
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("no answer on %s: %v", addr, err)
		}
		return c.Close()
	}
}

// UFWLogs: UFW's rules are in place and log what they block, read from its ip
// filter table. iptables-nft writes UFW's LOG rule either as nft's own log
// (with the "[UFW BLOCK]" prefix in the listing) or as a compatibility target
// (`xt target "LOG"`, no prefix shown): both count. Only reads.
func UFWLogs(list func() ([]byte, error)) func(context.Context) error {
	return func(context.Context) error {
		out, err := list()
		if err != nil {
			return fmt.Errorf("UFW's rules are missing (is UFW on?): %v", err)
		}
		s := string(out)
		if strings.Contains(s, "[UFW BLOCK]") {
			return nil
		}
		chain, ok := chainBody(s, "ufw-logging-deny")
		if !ok {
			return errors.New("UFW's rules are missing: is UFW on?")
		}
		if !strings.Contains(chain, " log") && !strings.Contains(chain, `xt target "LOG"`) {
			return errors.New("UFW doesn't log blocked packets: turn its logging on (ufw logging low)")
		}
		return nil
	}
}

// chainBody returns the rules of one chain in an `nft list table` listing.
func chainBody(listing, name string) (string, bool) {
	_, rest, ok := strings.Cut(listing, "chain "+name+" {")
	if !ok {
		return "", false
	}
	body, _, _ := strings.Cut(rest, "\n\t}")
	return body, true
}

// Addr joins a host and port, for TLS.
func Addr(host string, port uint16) string { return net.JoinHostPort(host, fmt.Sprint(port)) }
