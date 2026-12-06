package exposure

import (
	"testing"

	"github.com/gleicon/secskills/internal/finding"
	"github.com/gleicon/secskills/internal/probe"
)

// tlsInfo builds a *probe.TLSInfo for the finding tests.
func tlsInfo(jarm string, sans []string) *probe.TLSInfo {
	return &probe.TLSInfo{JARM: jarm, SANs: sans}
}

const sampleC2JARM = `C2/RED TEAM TOOL,SSL IMPLEMENTATION TESTED, JARM HASH, LINK TO TOOL
Mythic,python 3 w/aiohttp 3,2ad2ad0002ad2ad00042d42d000000ad9bf51cc3f5a1e29eecb81d0c7b06eb,https://github.com/its-a-feature/Mythic
Cobalt Strike,Java 11,07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1,https://www.cobaltstrike.com/
,,,
bad row with no hash,impl,notahash,link`

func TestParseC2JARM(t *testing.T) {
	entries, err := parseC2JARM([]byte(sampleC2JARM))
	if err != nil {
		t.Fatalf("parseC2JARM: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("want 2 usable entries (header + blank + bad-hash dropped), got %d: %+v", len(entries), entries)
	}
	// sorted by hash: 07d14... (Cobalt Strike) before 2ad2a... (Mythic)
	if entries[0].Tool != "Cobalt Strike" || entries[1].Tool != "Mythic" {
		t.Fatalf("unexpected tools/order: %+v", entries)
	}
}

func TestParseC2JARMEmpty(t *testing.T) {
	if _, err := parseC2JARM([]byte("header only\n,,,\n")); err == nil {
		t.Fatal("want error on a list with no usable rows")
	}
}

func TestC2JARMMatch(t *testing.T) {
	db := map[string]string{"07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1": "Cobalt Strike"}
	if got := C2JARMMatch(db, "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1"); got != "Cobalt Strike" {
		t.Fatalf("want Cobalt Strike, got %q", got)
	}
	// no match, empty, nil db, and the all-zero "no response" JARM never match.
	if got := C2JARMMatch(db, "deadbeef"); got != "" {
		t.Fatalf("want no match, got %q", got)
	}
	if got := C2JARMMatch(db, ""); got != "" {
		t.Fatalf("empty JARM should not match, got %q", got)
	}
	if got := C2JARMMatch(nil, "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1"); got != "" {
		t.Fatalf("nil db should not match, got %q", got)
	}
	zero := "00000000000000000000000000000000000000000000000000000000000000"
	if got := C2JARMMatch(map[string]string{zero: "x"}, zero); got != "" {
		t.Fatalf("all-zero JARM should never match, got %q", got)
	}
}

func hasSig(sigs []SANInfraSignature, id string) bool {
	for _, s := range sigs {
		if s.ID == id {
			return true
		}
	}
	return false
}

func TestMatchSANInfra(t *testing.T) {
	if !hasSig(matchSANInfra([]string{"rmm.example.com", "mesh.example.com", "api.example.com"}), "rmm") {
		t.Fatal("rmm.+mesh. should match the rmm signature")
	}
	if !hasSig(matchSANInfra([]string{"*.rmm.example.com", "*.mesh.example.com"}), "rmm") {
		t.Fatal("wildcard rmm./mesh. should match")
	}
	if hasSig(matchSANInfra([]string{"rmm.example.com", "api.example.com"}), "rmm") {
		t.Fatal("rmm. alone (no mesh.) must not match")
	}
	if len(matchSANInfra([]string{"www.example.com"})) != 0 {
		t.Fatal("ordinary SAN must not match any signature")
	}
}

func TestC2Findings(t *testing.T) {
	db := map[string]string{"07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1": "Cobalt Strike"}
	obs := []Observation{
		{IP: "203.0.113.10", Port: 443, TLS: tlsInfo("07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1", nil)},
		{IP: "203.0.113.11", Port: 443, TLS: tlsInfo("", []string{"rmm.corp.example", "mesh.corp.example"})},
		{IP: "203.0.113.12", Port: 443, TLS: tlsInfo("", []string{"www.example.com"})}, // clean
		{IP: "203.0.113.13", Port: 80}, // no TLS, but a ThreatFox hit
	}
	tfdb := map[string][]TFIoc{"203.0.113.13": {{Malware: "Cobalt Strike", ThreatType: "botnet_cc", Confidence: 100}}}
	fs := C2Findings(obs, db, tfdb)
	if len(fs) != 3 {
		t.Fatalf("want 3 findings (jarm + rmm + threatfox), got %d: %+v", len(fs), fs)
	}
	var sawJARM, sawRMM, sawTF bool
	for _, f := range fs {
		switch f.DetectorID {
		case DetectorC2JARM:
			sawJARM = true
			if f.Severity != "MEDIUM" {
				t.Errorf("jarm: want MEDIUM, got %s", f.Severity)
			}
		case DetectorSANInfra("rmm"):
			sawRMM = true
			if f.Severity != "MEDIUM" {
				t.Errorf("rmm: want MEDIUM, got %s", f.Severity)
			}
		case DetectorThreatFox:
			sawTF = true
			if f.Severity != "HIGH" {
				t.Errorf("threatfox: want HIGH, got %s", f.Severity)
			}
		}
	}
	if !sawJARM || !sawRMM || !sawTF {
		t.Fatalf("missing a detector: jarm=%v rmm=%v tf=%v", sawJARM, sawRMM, sawTF)
	}
}

func TestThreatFoxParseAndMatch(t *testing.T) {
	ok := []byte(`{"query_status":"ok","data":[{"malware_printable":"AsyncRAT","threat_type":"botnet_cc","confidence_level":75,"first_seen":"2026-01-01","last_seen":"2026-02-01"}]}`)
	st, iocs, err := parseThreatFox(ok)
	if err != nil || st != "ok" || len(iocs) != 1 {
		t.Fatalf("parse ok: st=%q n=%d err=%v", st, len(iocs), err)
	}
	none := []byte(`{"query_status":"no_result","data":[]}`)
	if st, iocs, err := parseThreatFox(none); err != nil || st != "no_result" || len(iocs) != 0 {
		t.Fatalf("parse no_result: st=%q n=%d err=%v", st, len(iocs), err)
	}
	db := map[string][]TFIoc{"203.0.113.9": {{Malware: "AsyncRAT", ThreatType: "botnet_cc", Confidence: 75}}}
	if got := ThreatFoxMatch(db, "203.0.113.9"); got != "AsyncRAT (botnet_cc)" {
		t.Fatalf("match: got %q", got)
	}
	if got := ThreatFoxMatch(db, "203.0.113.1"); got != "" {
		t.Fatalf("clean IP should not match, got %q", got)
	}
	if got := ThreatFoxMatch(nil, "203.0.113.9"); got != "" {
		t.Fatalf("nil db should not match, got %q", got)
	}
}

// A ThreatFox match must NOT be closed on a later run that simply lacks the
// feed cache (nil db). Fail-closed: no silent all-clear from a missing feed.
func TestSyncC2FindingsNoFailOpen(t *testing.T) {
	wd := t.TempDir()
	tfdb := map[string][]TFIoc{"203.0.113.50": {{Malware: "Sliver", ThreatType: "botnet_cc", Confidence: 100}}}
	obs := []Observation{{IP: "203.0.113.50", Port: 443, TLS: tlsInfo("", nil)}}

	// run 1: feed present -> finding opens
	c2 := C2Findings(obs, nil, tfdb)
	if _, err := SyncC2Findings(wd, nil, tfdb, c2); err != nil {
		t.Fatal(err)
	}
	id := FamilyC2TF + "203.0.113.50"
	if byIDLocal(wd)[id].Status != "open" {
		t.Fatalf("run1: ThreatFox finding should be open, got %q", byIDLocal(wd)[id].Status)
	}

	// run 2: feed cache GONE (nil) -> must NOT close the prior match
	c2 = C2Findings(obs, nil, nil)
	if _, err := SyncC2Findings(wd, nil, nil, c2); err != nil {
		t.Fatal(err)
	}
	if st := byIDLocal(wd)[id].Status; st != "open" {
		t.Fatalf("run2: missing feed must not close a ThreatFox finding, got %q", st)
	}

	// run 3: feed back, IP no longer malicious -> now it legitimately closes
	c2 = C2Findings(obs, nil, map[string][]TFIoc{})
	if _, err := SyncC2Findings(wd, nil, map[string][]TFIoc{}, c2); err != nil {
		t.Fatal(err)
	}
	if st := byIDLocal(wd)[id].Status; st != "mitigated" {
		t.Fatalf("run3: with feed present and no hit, should close, got %q", st)
	}
}

func byIDLocal(wd string) map[string]finding.Finding {
	m := map[string]finding.Finding{}
	for _, f := range finding.LoadWorkFindings(wd) {
		m[f.ID] = f
	}
	return m
}
