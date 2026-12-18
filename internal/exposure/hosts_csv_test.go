package exposure

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gleicon/secskills/internal/probe"
)

func TestHostsCSVAttribution(t *testing.T) {
	wd := t.TempDir()
	st := probe.Store{Path: filepath.Join(wd, "enriched-observations.jsonl")}
	// tenant with a real cert CN
	st.Append(probe.Observation{IP: "203.0.113.10", Port: 443, Service: "https",
		PTR: "203-0-113-10.user-content.example-cloud.net",
		TLS: &probe.TLSInfo{Subject: "crm.tenant.example.br", SANs: []string{"crm.tenant.example.br"}}})
	st.Append(probe.Observation{IP: "203.0.113.10", Port: 6379, Service: "redis"})
	// host with only a Traefik default cert -> owner falls back to PTR
	st.Append(probe.Observation{IP: "203.0.113.11", Port: 443, Service: "https",
		PTR: "node11.example-cloud.net",
		TLS: &probe.TLSInfo{Subject: "TRAEFIK DEFAULT CERT", SANs: []string{"b8d1b1eadd395098c0a349f0c092ab8a.0a"}}})

	csv, err := HostsCSV(wd)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(csv, "crm.tenant.example.br") {
		t.Error("real cert CN should be the owner")
	}
	// 203.0.113.10 should show both ports merged
	for _, l := range strings.Split(csv, "\n") {
		if strings.HasPrefix(l, "203.0.113.10,") {
			if !strings.Contains(l, "443,6379") {
				t.Errorf("ports not merged: %s", l)
			}
		}
		if strings.HasPrefix(l, "203.0.113.11,") {
			if !strings.Contains(l, "node11.example-cloud.net") {
				t.Errorf("Traefik default cert should fall back to PTR owner: %s", l)
			}
			if strings.Contains(l, "TRAEFIK") && strings.HasSuffix(strings.TrimSpace(l), "TRAEFIK DEFAULT CERT") {
				t.Errorf("default cert must not be used as owner: %s", l)
			}
		}
	}
	_ = os.Remove
}

func TestOwnerGuess(t *testing.T) {
	if g := ownerGuess("*.vipsolutions.com.br", nil, "x.ptr.net"); g != "vipsolutions.com.br" {
		t.Errorf("wildcard CN: got %q", g)
	}
	if g := ownerGuess("TRAEFIK DEFAULT CERT", []string{"b8d1b1eadd395098c0a349f0c092ab8a.x"}, "n11.cloud.net"); g != "n11.cloud.net" {
		t.Errorf("default cert + hex SAN should fall back to PTR: got %q", g)
	}
	if g := ownerGuess("", nil, ""); g != "(unresolved)" {
		t.Errorf("nothing: got %q", g)
	}
	if g := ownerGuess("Cloudflare Origin Certificate", []string{"real.tenant.io"}, ""); g != "real.tenant.io" {
		t.Errorf("CF origin cert should use the real SAN: got %q", g)
	}
}

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{"=cmd|'/C calc'!A0": "'=cmd|'/C calc'!A0", "+1": "'+1", "-2": "'-2", "@x": "'@x", "normal.tenant.io": "normal.tenant.io", "": ""}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q)=%q want %q", in, got, want)
		}
	}
}
