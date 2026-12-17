package checks

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bouncer/services"
)

func TestListens(t *testing.T) {
	ports := []services.Port{{Proto: "tcp", From: 2022, To: 2022}, {Proto: "udp", From: 51820, To: 51820}}
	ok := Listens(func() ([]services.Port, error) { return ports, nil }, "tcp", 2022)
	if err := ok(context.Background()); err != nil {
		t.Fatal(err)
	}
	bad := Listens(func() ([]services.Port, error) { return ports, nil }, "tcp", 22)
	if err := bad(context.Background()); err == nil || !strings.Contains(err.Error(), "22/tcp") {
		t.Fatalf("err %v", err)
	}
	fail := Listens(func() ([]services.Port, error) { return nil, errors.New("no /proc") }, "tcp", 22)
	if err := fail(context.Background()); err == nil {
		t.Fatal("no error")
	}
}

func TestTLS(t *testing.T) {
	var requests int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++ }))
	defer srv.Close()
	if err := TLS(srv.Listener.Addr().String())(context.Background()); err != nil {
		t.Fatal(err)
	}
	if requests != 0 {
		t.Fatalf("%d requests: the check must not land in the access log", requests)
	}
	// a port that takes connections but speaks no TLS
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-x\r\n"))
			c.Close()
		}
	}()
	defer l.Close()
	if err := TLS(l.Addr().String())(context.Background()); err == nil {
		t.Fatal("no error for a port without TLS")
	}
}

func TestUFWLogs(t *testing.T) {
	on := "table ip filter {\n\tchain ufw-logging-deny {\n\t\tlimit rate 3/minute burst 10 packets counter log prefix \"[UFW BLOCK] \"\n\t}\n}"
	if err := UFWLogs(func() ([]byte, error) { return []byte(on), nil })(context.Background()); err != nil {
		t.Fatal(err)
	}
	// iptables-nft may keep LOG as a compatibility target, without the prefix text
	xt := "table ip filter {\n\tchain ufw-logging-deny {\n\t\tlimit rate 3/minute burst 10 packets counter xt target \"LOG\"\n\t}\n\tchain ufw-user-input {\n\t}\n}"
	if err := UFWLogs(func() ([]byte, error) { return []byte(xt), nil })(context.Background()); err != nil {
		t.Fatal(err)
	}
	none := "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}"
	if err := UFWLogs(func() ([]byte, error) { return []byte(none), nil })(context.Background()); err == nil || !strings.Contains(err.Error(), "is UFW on") {
		t.Fatalf("err %v", err)
	}
	off := "table ip filter {\n\tchain ufw-logging-deny {\n\t}\n\tchain ufw-user-input {\n\t\tcounter log prefix \"[other] \"\n\t}\n}"
	if err := UFWLogs(func() ([]byte, error) { return []byte(off), nil })(context.Background()); err == nil {
		t.Fatal("no error with UFW's logging off")
	}
	if err := UFWLogs(func() ([]byte, error) { return nil, errors.New("No such file or directory") })(context.Background()); err == nil {
		t.Fatal("no error without the table")
	}
}
