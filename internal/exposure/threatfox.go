package exposure

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/gleicon/secskills/internal/fetch"
)

// ThreatFox ingest: abuse.ch ThreatFox is a confirmed-malicious IOC database
// (C2 / malware infrastructure). Unlike the C2-JARM list (a behavioural lead),
// a ThreatFox hit on one of our own asset IPs is intelligence that the IP is
// catalogued as malicious — a HIGH finding, not a lead.
//
// Since 2026-10-21 abuse.ch requires an Auth-Key for every request. The key is
// a secret: it is read from the environment (SECSKILLS_ABUSECH_KEY), passed as
// the Auth-Key header, and NEVER printed, cached, or written to a finding. The
// public per-IP search endpoint searches the full IOC history.

const threatFoxURL = "https://threatfox-api.abuse.ch/api/v1/"

// abuseKeyEnv is an optional environment override for the abuse.ch Auth-Key.
// The key is a secret: it is read from env or the homedir config file (never
// from source), and never echoed, cached, or written to a finding.
const abuseKeyEnv = "SECSKILLS_ABUSECH_KEY"

// configPath is the owner-only credentials file: ~/.secskills/config.json.
func configPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".secskills", "config.json")
}

// secskillsConfig is the homedir credentials/config file. Keys live here, never
// in source or in the repo.
type secskillsConfig struct {
	AbusechKey string `json:"abusech_key,omitempty"`
}

// loadConfig reads ~/.secskills/config.json, or a zero config when absent.
func loadConfig() secskillsConfig {
	var c secskillsConfig
	if b, err := os.ReadFile(configPath()); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}

// AbuseKey returns the abuse.ch Auth-Key: the env override first (handy for
// one-off runs), else the homedir config file. "" when neither is set.
func AbuseKey() string {
	if v := strings.TrimSpace(os.Getenv(abuseKeyEnv)); v != "" {
		return v
	}
	return strings.TrimSpace(loadConfig().AbusechKey)
}

// TFIoc is the subset of a ThreatFox IOC record we keep. The malware/threat
// labels are intelligence; the raw ioc value (which may embed a port) is not
// retained beyond the IP key.
type TFIoc struct {
	Malware    string `json:"malware_printable"`
	ThreatType string `json:"threat_type"`
	Confidence int    `json:"confidence_level"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
}

// tfResponse keeps Data raw because ThreatFox returns an ARRAY of IOCs on
// "ok" but a STRING ("Your search did not yield any results") on "no_result".
type tfResponse struct {
	QueryStatus string          `json:"query_status"`
	Data        json.RawMessage `json:"data"`
}

// parseThreatFox extracts IOC records from a ThreatFox search_ioc response. A
// "no_result" status (or any non-array data) yields no records and no error —
// the IP is simply clean. Pure, so it is unit-tested without network or a key.
func parseThreatFox(body []byte) (string, []TFIoc, error) {
	var r tfResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return "", nil, err
	}
	var iocs []TFIoc
	if r.QueryStatus == "ok" && len(r.Data) > 0 && r.Data[0] == '[' {
		if err := json.Unmarshal(r.Data, &iocs); err != nil {
			return r.QueryStatus, nil, err
		}
	}
	return r.QueryStatus, iocs, nil
}

// tfLabel collapses an IOC set to one short "malware (threat)" label for the
// highest-confidence record, for a finding title.
func tfLabel(iocs []TFIoc) string {
	if len(iocs) == 0 {
		return "unknown"
	}
	best := iocs[0]
	for _, i := range iocs[1:] {
		if i.Confidence > best.Confidence {
			best = i
		}
	}
	m := best.Malware
	if m == "" {
		m = "unclassified"
	}
	if best.ThreatType != "" {
		return fmt.Sprintf("%s (%s)", m, best.ThreatType)
	}
	return m
}

// FeedThreatFox looks up the given IPs in ThreatFox and caches the hits so
// enrich can cross-reference offline. Usage:
//
//	SECSKILLS_ABUSECH_KEY=... secskills feed threatfox --ip 203.0.113.10,203.0.113.11
func FeedThreatFox(args []string) error {
	fs := flag.NewFlagSet("feed threatfox", flag.ContinueOnError)
	ips := fs.String("ip", "", "comma-separated IPs to look up")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key := AbuseKey()
	if key == "" {
		return fmt.Errorf("feed threatfox needs an abuse.ch Auth-Key: set %q in %s or export %s (free at https://auth.abuse.ch/)",
			"abusech_key", configPath(), abuseKeyEnv)
	}
	list := splitCSV(*ips)
	if len(list) == 0 {
		return fmt.Errorf("usage: secskills feed threatfox --ip 203.0.113.10,203.0.113.11")
	}
	hdr := map[string]string{"Auth-Key": key}

	db := LoadThreatFox()
	if db == nil {
		db = map[string][]TFIoc{}
	}
	var added []string
	hits := 0
	for _, ip := range list {
		body, err := fetch.HTTPDoHeaders("abusech-threatfox", "POST", threatFoxURL,
			fmt.Sprintf(`{"query":"search_ioc","search_term":%q}`, ip), hdr, 2)
		if err != nil {
			return fmt.Errorf("threatfox lookup %s: %w", ip, err)
		}
		status, iocs, err := parseThreatFox(body)
		if err != nil {
			return fmt.Errorf("threatfox parse %s: %w", ip, err)
		}
		if status == "ok" && len(iocs) > 0 {
			hits++
			if _, seen := db[ip]; !seen {
				added = append(added, ip)
			}
			db[ip] = iocs
			fmt.Printf("  [THREATFOX] %s -> %s\n", ip, tfLabel(iocs))
		}
	}
	dir := feedDir()
	os.MkdirAll(dir, 0o755)
	b, _ := json.MarshalIndent(db, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, "threatfox.json"), b, 0o644); err != nil {
		return err
	}
	sort.Strings(added)
	if err := appendDelta("abusech-threatfox", added); err != nil {
		return err
	}
	fmt.Printf("[threatfox] %d IPs queried, %d malicious, %d new -> %s\n",
		len(list), hits, len(added), filepath.Join(dir, "threatfox.json"))
	return nil
}

// LoadThreatFox reads the cached ThreatFox hits into an ip->IOCs map, or nil.
func LoadThreatFox() map[string][]TFIoc {
	b, err := os.ReadFile(filepath.Join(feedDir(), "threatfox.json"))
	if err != nil {
		return nil
	}
	var db map[string][]TFIoc
	if json.Unmarshal(b, &db) != nil {
		return nil
	}
	return db
}

// ThreatFoxMatch returns a short malware label when ip is a cached ThreatFox
// hit, or "" otherwise.
func ThreatFoxMatch(db map[string][]TFIoc, ip string) string {
	if db == nil {
		return ""
	}
	if iocs, ok := db[ip]; ok && len(iocs) > 0 {
		return tfLabel(iocs)
	}
	return ""
}
