package exposure

import (
	"bufio"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/gleicon/secskills/internal/tooling"

	"github.com/gleicon/secskills"
	"github.com/gleicon/secskills/internal/fetch"
	"github.com/gleicon/secskills/internal/probe"
)

// Authenticated-exposure check for internet-reachable datastores (owner-directed,
// intrusive tier). It answers one question per datastore, read-only: is it OPEN
// (reachable with no authentication) or does it accept a DEFAULT vendor
// credential? It NEVER brute-forces (a small fixed default set only), never
// reads data beyond a single liveness command, and never writes. The working
// default is reported so the administrator can change it.
//
// Gated twice: --confirm and --intrusive-confirm. These are authentication
// attempts against third-party hosts and must be an explicit, owner-authorized act.

// CredPair is one vendor default credential.
type CredPair struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

// LoadDefaultCreds returns the embedded default credentials by service.
func LoadDefaultCreds() (map[string][]CredPair, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(secskills.DefaultCredentials, &raw); err != nil {
		return nil, err
	}
	m := map[string][]CredPair{}
	for k, v := range raw {
		if k == "_comment" {
			continue
		}
		var pairs []CredPair
		if json.Unmarshal(v, &pairs) == nil {
			m[k] = pairs
		}
	}
	return m, nil
}

// DbResult is one datastore's authentication posture.
type DBResult struct {
	IP      string `json:"ip"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Status  string `json:"status"` // OPEN-NOAUTH | DEFAULT-CRED | AUTH-ENFORCED | UNREACHABLE | NOT-TESTED
	Detail  string `json:"detail"`
}

func (r DBResult) critical() bool { return r.Status == "OPEN-NOAUTH" || r.Status == "DEFAULT-CRED" }

// ---- redis: native RESP, read-only ----

// RedisCheck reports whether Redis at addr is open or accepts a default password.
func RedisCheck(addr string, creds []CredPair) DBResult {
	// Open? INFO without AUTH.
	resp, ok := redisCmd(addr, "INFO server\r\n", "")
	if !ok {
		return DBResult{Status: "UNREACHABLE"}
	}
	if !strings.Contains(resp, "NOAUTH") && (strings.Contains(resp, "redis_version") || strings.HasPrefix(resp, "$")) {
		return DBResult{Status: "OPEN-NOAUTH", Detail: "INFO answered without authentication"}
	}
	// Auth required: try default passwords (read-only PING after AUTH).
	for _, c := range creds {
		if c.Pass == "" {
			continue
		}
		if r, ok := redisCmd(addr, fmt.Sprintf("AUTH %s\r\nPING\r\n", c.Pass), ""); ok && strings.Contains(r, "+PONG") && !strings.Contains(r, "ERR") {
			return DBResult{Status: "DEFAULT-CRED", Detail: "redis AUTH accepts default password: " + c.Pass}
		}
	}
	return DBResult{Status: "AUTH-ENFORCED", Detail: "requires authentication; no default password accepted"}
}

func redisCmd(addr, cmd, _ string) (string, bool) {
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return "", false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return "", false
	}
	buf := make([]byte, 4096)
	n, _ := bufio.NewReader(conn).Read(buf)
	return string(buf[:n]), true
}

// ---- elasticsearch: native HTTP, read-only ----

// ESCheck reports whether Elasticsearch is open or accepts a default credential.
func ESCheck(ip string, port int, creds []CredPair) DBResult {
	guard := func(u string) error { return probe.SafeURL(u, false) }
	client := probe.NewClient(guard, fetch.UserAgent, false)
	base := fmt.Sprintf("http://%s:%d", ip, port)
	// Open? cluster health with no auth.
	if status, _, body, ok := client.GetWithBody(base+"/_cluster/health", 8192); ok && status == 200 && strings.Contains(body, "cluster_name") {
		return DBResult{Status: "OPEN-NOAUTH", Detail: "/_cluster/health readable without authentication"}
	}
	// Default basic-auth creds (read-only GET /).
	for _, c := range creds {
		if basicAuthGet(client, base+"/_cluster/health", c.User, c.Pass) {
			return DBResult{Status: "DEFAULT-CRED", Detail: fmt.Sprintf("accepts default credential %s:%s", c.User, c.Pass)}
		}
	}
	return DBResult{Status: "AUTH-ENFORCED", Detail: "requires authentication; no default credential accepted"}
}

// ---- mongodb: native OP_MSG listDatabases, read-only (open check only) ----

// MongoCheck reports whether MongoDB at addr lists databases without auth.
func MongoCheck(addr string) DBResult {
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return DBResult{Status: "UNREACHABLE"}
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	msg := mongoOpMsg(bsonListDatabases())
	if _, err := conn.Write(msg); err != nil {
		return DBResult{Status: "UNREACHABLE"}
	}
	hdr := make([]byte, 16)
	if _, err := conn.Read(hdr); err != nil {
		return DBResult{Status: "UNREACHABLE"}
	}
	total := int(binary.LittleEndian.Uint32(hdr[0:4]))
	if total < 16 || total > 1<<20 {
		return DBResult{Status: "AUTH-ENFORCED", Detail: "unexpected mongo reply"}
	}
	rest := make([]byte, total-16)
	fetch.ReadFull(conn, rest)
	reply := string(rest)
	switch {
	case strings.Contains(reply, "databases") || strings.Contains(reply, "totalSize"):
		return DBResult{Status: "OPEN-NOAUTH", Detail: "listDatabases returned without authentication"}
	case strings.Contains(reply, "Unauthorized") || strings.Contains(reply, "requires authentication") || strings.Contains(reply, "not authorized"):
		return DBResult{Status: "AUTH-ENFORCED", Detail: "authentication required (no default-cred attempt: SCRAM not implemented)"}
	default:
		return DBResult{Status: "AUTH-ENFORCED", Detail: "reachable; command refused without clear data"}
	}
}

// ---- mysql: via the mysql client when present, read-only SELECT 1 ----

// MySQLCheck tries the default credentials with the mysql client, read-only.
func MySQLCheck(ip string, port int, creds []CredPair) DBResult {
	if !tooling.Has("mysql") {
		return DBResult{Status: "NOT-TESTED", Detail: "mysql client absent; reachable datastore not credential-tested"}
	}
	for _, c := range creds {
		cmd := exec.Command("mysql", "-h", ip, "-P", fmt.Sprint(port), "-u", c.User,
			"--connect-timeout=4", "--protocol=TCP", "-N", "-B", "-e", "SELECT 1")
		cmd.Env = append(os.Environ(), "MYSQL_PWD="+c.Pass) // never on the command line
		out, err := cmd.CombinedOutput()
		if err == nil && strings.Contains(string(out), "1") {
			shown := c.Pass
			if shown == "" {
				shown = "(empty)"
			}
			return DBResult{Status: "DEFAULT-CRED", Detail: fmt.Sprintf("mysql accepts default credential %s / %s", c.User, shown)}
		}
	}
	return DBResult{Status: "AUTH-ENFORCED", Detail: "requires authentication; no default credential accepted"}
}

// ---- postgresql: native protocol v3, read-only auth handshake ----

// PostgresCheck reports whether PostgreSQL at ip:port is reachable with no
// authentication (trust) or accepts a default credential. It speaks the v3
// startup protocol directly (no client needed) and completes at most the
// authentication exchange — it never issues a query, reads, or writes. SCRAM
// (SASL) default-cred testing is not attempted (reported AUTH-ENFORCED).
func PostgresCheck(ip string, port int, creds []CredPair) DBResult {
	addr := net.JoinHostPort(ip, fmt.Sprint(port))
	// 1. Trust / no-auth: a startup as "postgres" that returns AuthenticationOk.
	switch st, _ := pgAuth(addr, "postgres", "postgres", ""); st {
	case pgTrust:
		return DBResult{Status: "OPEN-NOAUTH", Detail: "startup returned AuthenticationOk with no password (trust)"}
	case pgUnreachable:
		return DBResult{Status: "UNREACHABLE"}
	}
	// 2. Default credentials (cleartext or md5; SCRAM skipped).
	scram := false
	for _, c := range creds {
		st, _ := pgAuth(addr, c.User, "postgres", c.Pass)
		switch st {
		case pgOK:
			shown := c.Pass
			if shown == "" {
				shown = "(empty)"
			}
			return DBResult{Status: "DEFAULT-CRED", Detail: fmt.Sprintf("postgres accepts default credential %s / %s", c.User, shown)}
		case pgSCRAM:
			scram = true
		}
	}
	if scram {
		return DBResult{Status: "AUTH-ENFORCED", Detail: "SCRAM-SHA-256 required (no default-cred attempt: SCRAM not implemented)"}
	}
	return DBResult{Status: "AUTH-ENFORCED", Detail: "requires authentication; no default credential accepted"}
}

type pgStatus int

const (
	pgUnreachable pgStatus = iota
	pgTrust                // AuthenticationOk with no password sent
	pgOK                   // auth completed with the supplied password
	pgAuthReq              // authentication required, not satisfied
	pgSCRAM                // SASL/SCRAM requested
	pgReject               // ErrorResponse (e.g. pg_hba rejection)
)

// pgAuth runs the v3 startup for one (user,password) and classifies the result.
// It sends a password only when the server requests cleartext or md5.
func pgAuth(addr, user, db, pass string) (pgStatus, string) {
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return pgUnreachable, ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(pgStartup(user, db)); err != nil {
		return pgUnreachable, ""
	}
	r := bufio.NewReader(conn)
	sentPass := false
	for {
		t, err := r.ReadByte()
		if err != nil {
			return pgAuthReq, ""
		}
		var l uint32
		if binary.Read(r, binary.BigEndian, &l) != nil || l < 4 {
			return pgAuthReq, ""
		}
		payload := make([]byte, int(l)-4)
		if _, err := readFullBuf(r, payload); err != nil {
			return pgAuthReq, ""
		}
		switch t {
		case 'E': // ErrorResponse
			return pgReject, string(payload)
		case 'R': // Authentication*
			if len(payload) < 4 {
				return pgAuthReq, ""
			}
			code := binary.BigEndian.Uint32(payload[0:4])
			switch code {
			case 0: // AuthenticationOk
				if !sentPass && user == "postgres" {
					return pgTrust, ""
				}
				return pgOK, ""
			case 3: // cleartext
				conn.Write(pgPassword(pass))
				sentPass = true
			case 5: // md5
				if len(payload) < 8 {
					return pgAuthReq, ""
				}
				conn.Write(pgPassword(pgMD5(user, pass, payload[4:8])))
				sentPass = true
			case 10: // SASL
				return pgSCRAM, ""
			default:
				return pgAuthReq, ""
			}
		default:
			// ParameterStatus/BackendKeyData/ReadyForQuery after a successful auth
			if t == 'S' || t == 'K' || t == 'Z' {
				return pgOK, ""
			}
		}
	}
}

// pgStartup builds a v3 StartupMessage for user/database.
func pgStartup(user, db string) []byte {
	params := []byte("user\x00" + user + "\x00database\x00" + db + "\x00\x00")
	msg := make([]byte, 8)
	binary.BigEndian.PutUint32(msg[4:], 196608) // protocol 3.0
	msg = append(msg, params...)
	binary.BigEndian.PutUint32(msg[0:], uint32(len(msg)))
	return msg
}

// pgPassword builds a PasswordMessage ('p').
func pgPassword(pw string) []byte {
	body := append([]byte(pw), 0x00)
	out := []byte{'p', 0, 0, 0, 0}
	binary.BigEndian.PutUint32(out[1:], uint32(len(body)+4))
	return append(out, body...)
}

// pgMD5 computes the md5 password token: "md5" + md5(md5(pass+user)+salt).
func pgMD5(user, pass string, salt []byte) string {
	inner := md5.Sum([]byte(pass + user))
	outer := md5.Sum([]byte(hex.EncodeToString(inner[:]) + string(salt)))
	return "md5" + hex.EncodeToString(outer[:])
}

// readFullBuf fills buf from a buffered reader.
func readFullBuf(r *bufio.Reader, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := r.Read(buf[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// ---- helpers ----

func basicAuthGet(client *probe.Client, url, user, pass string) bool {
	// probe.Client has no header injection; do a minimal authed GET here. Reuse
	// the guard by constructing a userinfo URL is unsafe, so use a dedicated
	// request via the standard library with the same non-destructive settings.
	status, _, body, ok := client.GetWithBasicAuth(url, user, pass, 8192)
	return ok && status == 200 && strings.Contains(body, "cluster_name")
}

// mongoOpMsg wraps a BSON command document in an OP_MSG frame.
func mongoOpMsg(doc []byte) []byte {
	body := make([]byte, 0, 5+len(doc))
	body = append(body, 0, 0, 0, 0) // flagBits = 0
	body = append(body, 0x00)       // section kind 0: single document
	body = append(body, doc...)
	total := 16 + len(body)
	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out[0:4], uint32(total))
	binary.LittleEndian.PutUint32(out[4:8], 1)      // requestID
	binary.LittleEndian.PutUint32(out[8:12], 0)     // responseTo
	binary.LittleEndian.PutUint32(out[12:16], 2013) // opCode OP_MSG
	return append(out, body...)
}

// bsonListDatabases builds {listDatabases:1, nameOnly:true, $db:"admin"}.
func bsonListDatabases() []byte {
	var b []byte
	b = append(b, 0x10) // int32
	b = append(b, []byte("listDatabases")...)
	b = append(b, 0x00)
	b = append(b, 1, 0, 0, 0)
	b = append(b, 0x08) // bool
	b = append(b, []byte("nameOnly")...)
	b = append(b, 0x00)
	b = append(b, 0x01)
	b = append(b, 0x02) // string
	b = append(b, []byte("$db")...)
	b = append(b, 0x00)
	admin := append([]byte("admin"), 0x00)
	ln := make([]byte, 4)
	binary.LittleEndian.PutUint32(ln, uint32(len(admin)))
	b = append(b, ln...)
	b = append(b, admin...)
	b = append(b, 0x00) // end of doc

	total := len(b) + 4
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(total))
	return append(out, b...)
}

// ReportDBCheck prints the datastore results and where they were written.
func ReportDBCheck(results []DBResult, out string) {
	crit := 0
	for _, r := range results {
		if r.critical() {
			crit++
		}
	}
	fmt.Printf("dbcheck: %d datastores, %d OPEN or DEFAULT-CRED -> %s\n", len(results), crit, out)
	for _, r := range results {
		mark := "  "
		if r.critical() {
			mark = "!!"
		}
		fmt.Printf("%s %-20s %-14s %-15s %s\n", mark, fmt.Sprintf("%s:%d", r.IP, r.Port), r.Service, r.Status, r.Detail)
	}
}
