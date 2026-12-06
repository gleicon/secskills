package exposure

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/gleicon/secskills/internal/fetch"
)

// C2-JARM ingest: JARM is an active TLS-server fingerprint. The same install
// script (Cobalt Strike, Sliver, Mythic, Metasploit, Merlin, …) produces the
// same JARM regardless of the certificate the operator later swaps in, so a
// JARM that matches a known-C2 hash is a strong infrastructure signal that no
// port or banner reveals. The open cedowens/C2-JARM list is the reference set.
//
// This mirrors the KEV feed: fetched through the throttled layer (a GitHub raw
// file — no target host is touched, so no gate applies), parsed with the stdlib
// csv reader (never by hand), cached, and diffed so a c2jarm.updated event
// fires only when the list actually changes. The cached DB is then an offline
// lookup for enrich.

const c2jarmURL = "https://raw.githubusercontent.com/cedowens/C2-JARM/main/hashes.csv"

// C2JARMEntry is one known-C2 JARM signature.
type C2JARMEntry struct {
	Tool string `json:"tool"` // e.g. "Cobalt Strike"
	Hash string `json:"hash"` // 62-hex JARM
	Link string `json:"link,omitempty"`
}

// parseC2JARM extracts entries from the C2-JARM hashes.csv. The file's columns
// are: tool, ssl implementation tested, jarm hash, link. The header row and any
// row without a plausible JARM hash are skipped. Pure, so it is unit-tested
// without the network.
func parseC2JARM(body []byte) ([]C2JARMEntry, error) {
	r := csv.NewReader(strings.NewReader(string(body)))
	r.FieldsPerRecord = -1 // tolerate ragged rows
	rows, err := r.ReadAll()
	if err != nil {
		return nil, err
	}
	var out []C2JARMEntry
	for _, row := range rows {
		if len(row) < 3 {
			continue
		}
		hash := strings.TrimSpace(row[2])
		// A JARM hash is 62 lowercase hex chars; the header's "JARM HASH" and
		// blank cells are rejected here.
		if !isJARMHash(hash) {
			continue
		}
		e := C2JARMEntry{Tool: strings.TrimSpace(row[0]), Hash: hash}
		if len(row) >= 4 {
			e.Link = strings.TrimSpace(row[3])
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("C2-JARM list has no usable rows")
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hash != out[j].Hash {
			return out[i].Hash < out[j].Hash
		}
		return out[i].Tool < out[j].Tool
	})
	return out, nil
}

// isJARMHash reports whether s is a 62-char hex JARM fingerprint. An all-zero
// JARM ("no TLS response") is a valid shape but carries no signal, so it is
// still accepted here (filtering by meaning is the matcher's job).
func isJARMHash(s string) bool {
	if len(s) != 62 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// c2jarmSet returns the hashes as a set, for delta computation.
func c2jarmSet(entries []C2JARMEntry) map[string]bool {
	s := make(map[string]bool, len(entries))
	for _, e := range entries {
		s[e.Hash] = true
	}
	return s
}

// FeedC2JARM ingests the open C2-JARM signature list, caches it, and reports
// the delta since the last run (newly-added C2 fingerprints).
func FeedC2JARM(args []string) error {
	fs := flag.NewFlagSet("feed c2jarm", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	body, err := fetch.HTTPDo("c2-jarm", "GET", c2jarmURL, "", 2)
	if err != nil {
		return fmt.Errorf("fetch C2-JARM: %w", err)
	}
	entries, err := parseC2JARM(body)
	if err != nil {
		return err
	}

	dir := feedDir()
	os.MkdirAll(dir, 0o755)
	cachePath := filepath.Join(dir, "c2jarm.json")

	var prev []C2JARMEntry
	if b, err := os.ReadFile(cachePath); err == nil {
		json.Unmarshal(b, &prev)
	}
	prevSet, curSet := c2jarmSet(prev), c2jarmSet(entries)
	var added, removed []string
	for h := range curSet {
		if !prevSet[h] {
			added = append(added, h)
		}
	}
	for h := range prevSet {
		if !curSet[h] {
			removed = append(removed, h)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)

	if len(added) == 0 && len(removed) == 0 && len(prev) == len(entries) {
		fmt.Printf("[c2jarm] %d signatures (unchanged)\n", len(entries))
		return nil
	}
	b, _ := json.MarshalIndent(entries, "", "  ")
	if err := os.WriteFile(cachePath, b, 0o644); err != nil {
		return err
	}
	if err := appendDelta("c2-jarm", added); err != nil {
		return err
	}
	fmt.Printf("[c2jarm] %d signatures (+%d new, -%d removed) -> %s\n", len(entries), len(added), len(removed), cachePath)
	return nil
}

// LoadC2JARM reads the cached C2-JARM list into a hash->tool map, or nil when
// the feed has never been fetched. Offline; enrich uses it to classify a JARM.
func LoadC2JARM() map[string]string {
	b, err := os.ReadFile(filepath.Join(feedDir(), "c2jarm.json"))
	if err != nil {
		return nil
	}
	var entries []C2JARMEntry
	if json.Unmarshal(b, &entries) != nil {
		return nil
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		out[e.Hash] = e.Tool
	}
	return out
}

// C2JARMMatch returns the C2 tool whose JARM equals hash, or "" for no match.
// An empty or all-zero JARM never matches (it means "no TLS response").
func C2JARMMatch(db map[string]string, hash string) string {
	if db == nil || hash == "" || strings.HasPrefix(hash, "00000000") {
		return ""
	}
	return db[hash]
}
