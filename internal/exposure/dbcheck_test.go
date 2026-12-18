package exposure

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
)

func TestLoadDefaultCreds(t *testing.T) {
	m, err := LoadDefaultCreds()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m["_comment"]; ok {
		t.Error("_comment must be stripped")
	}
	for _, svc := range []string{"redis", "elasticsearch", "mysql", "mongodb"} {
		if len(m[svc]) == 0 {
			t.Errorf("no default creds for %s", svc)
		}
	}
	// The classic ES default must be present.
	found := false
	for _, c := range m["elasticsearch"] {
		if c.User == "elastic" && c.Pass == "changeme" {
			found = true
		}
	}
	if !found {
		t.Error("elastic:changeme default must be in the set")
	}
}

func TestMongoFrameLength(t *testing.T) {
	msg := mongoOpMsg(bsonListDatabases())
	if got := binary.LittleEndian.Uint32(msg[0:4]); int(got) != len(msg) {
		t.Fatalf("OP_MSG length field %d != actual %d", got, len(msg))
	}
	if op := binary.LittleEndian.Uint32(msg[12:16]); op != 2013 {
		t.Fatalf("opCode = %d, want 2013 (OP_MSG)", op)
	}
	doc := bsonListDatabases()
	if got := binary.LittleEndian.Uint32(doc[0:4]); int(got) != len(doc) {
		t.Fatalf("BSON length field %d != actual %d", got, len(doc))
	}
}

func TestDBResultCritical(t *testing.T) {
	if !(DBResult{Status: "OPEN-NOAUTH"}).critical() || !(DBResult{Status: "DEFAULT-CRED"}).critical() {
		t.Error("OPEN-NOAUTH and DEFAULT-CRED are critical")
	}
	if (DBResult{Status: "AUTH-ENFORCED"}).critical() {
		t.Error("AUTH-ENFORCED is not critical")
	}
}

// mockPG starts a fake Postgres that replies to the first startup with the
// given auth code, then (for cleartext/md5) accepts any password as OK.
func mockPG(t *testing.T, authCode uint32) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	rmsg := func(code uint32, extra []byte) []byte {
		body := make([]byte, 4)
		binary.BigEndian.PutUint32(body, code)
		body = append(body, extra...)
		out := []byte{'R', 0, 0, 0, 0}
		binary.BigEndian.PutUint32(out[1:], uint32(len(body)+4))
		return append(out, body...)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				hdr := make([]byte, 4)
				io.ReadFull(c, hdr)
				rest := make([]byte, int(binary.BigEndian.Uint32(hdr))-4)
				io.ReadFull(c, rest) // startup body
				switch authCode {
				case 0:
					c.Write(rmsg(0, nil))
				case 3:
					c.Write(rmsg(3, nil))
					p := make([]byte, 5)
					io.ReadFull(c, p) // 'p' + len
					io.ReadFull(c, make([]byte, int(binary.BigEndian.Uint32(p[1:]))-4))
					c.Write(rmsg(0, nil)) // accept
				case 5:
					c.Write(rmsg(5, []byte{1, 2, 3, 4}))
					c.Write([]byte{'E', 0, 0, 0, 5, 0}) // reject after md5
				case 999:
					c.Write([]byte{'E', 0, 0, 0, 5, 0}) // ErrorResponse (pg_hba reject)
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestPostgresCheck(t *testing.T) {
	host := func(addr string) (string, int) {
		h, p, _ := net.SplitHostPort(addr)
		var port int
		fmt.Sscanf(p, "%d", &port)
		return h, port
	}
	creds := []CredPair{{User: "postgres", Pass: "postgres"}}

	ip, port := host(mockPG(t, 0))
	if r := PostgresCheck(ip, port, creds); r.Status != "OPEN-NOAUTH" {
		t.Errorf("trust: want OPEN-NOAUTH, got %s (%s)", r.Status, r.Detail)
	}
	ip, port = host(mockPG(t, 3))
	if r := PostgresCheck(ip, port, creds); r.Status != "DEFAULT-CRED" {
		t.Errorf("cleartext default: want DEFAULT-CRED, got %s (%s)", r.Status, r.Detail)
	}
	ip, port = host(mockPG(t, 5))
	if r := PostgresCheck(ip, port, creds); r.Status != "AUTH-ENFORCED" {
		t.Errorf("md5 reject: want AUTH-ENFORCED, got %s (%s)", r.Status, r.Detail)
	}
	ip, port = host(mockPG(t, 999))
	if r := PostgresCheck(ip, port, creds); r.Status != "AUTH-ENFORCED" {
		t.Errorf("pg_hba reject: want AUTH-ENFORCED, got %s (%s)", r.Status, r.Detail)
	}
	if r := PostgresCheck("127.0.0.1", 1, creds); r.Status != "UNREACHABLE" {
		t.Errorf("closed port: want UNREACHABLE, got %s", r.Status)
	}
}

func TestPGMD5(t *testing.T) {
	// token shape: md5 + 32 hex chars, deterministic.
	got := pgMD5("postgres", "postgres", []byte{1, 2, 3, 4})
	if len(got) != 35 || got[:3] != "md5" {
		t.Fatalf("pgMD5 shape wrong: %q", got)
	}
}
