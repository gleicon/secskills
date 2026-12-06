package exposure

import (
	"regexp"

	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/gleicon/secskills/internal/netsec"

	"github.com/gleicon/secskills/internal/finding"
	"github.com/gleicon/secskills/internal/intel"
)

// Network-block results become ordinary findings in the assessment workdir, so
// report, retest, tickets, export, override and attest treat a block exactly
// like an app target. IDs are deterministic per (family, asset, condition): a
// re-run updates a finding instead of duplicating it, and SyncFindings closes
// the ones a re-run no longer produces.
const (
	FamilyLeak = "NET-LEAK-"
	FamilyDB   = "NET-DB-"
	FamilyCVE  = "NET-CVE-"
	// FamilyC2 is the umbrella prefix for all threat-signal findings (report
	// grouping). Each detector has its own sub-family so a re-run closes stale
	// findings only within the detectors that actually had input this run —
	// never closing a ThreatFox/JARM finding just because its feed was absent.
	FamilyC2     = "NET-C2-"
	FamilyC2JARM = "NET-C2-JARM-"
	FamilyC2SAN  = "NET-C2-SAN-"
	FamilyC2TF   = "NET-C2-TF-"
)

// DetectorC2JARM flags a TLS JARM that matches a known-C2 framework signature.
const DetectorC2JARM = "tls.jarm-c2-match@1"

// SANInfraSignature is one entry in the default-certificate SAN fingerprint
// registry: a named class of infrastructure recognised by the hostname labels
// its default cert carries (what a bare IP serves without SNI — the pivot
// Shodan/Censys/Hunt.io use). RMM is one case; the registry is the extension
// point, so adding a class is data here, not new code at the call site.
//
// A signature matches when EVERY pattern in AllOf is present across the SAN
// set. A pattern matches a SAN as a leading label ("rmm." vs "rmm.x.com",
// wildcards stripped) or an interior label (".rmm.").
type SANInfraSignature struct {
	ID       string // detector/key suffix, e.g. "rmm"
	Label    string // human label for the finding title
	Severity string
	AllOf    []string // label patterns that must all be present
}

// sanInfraSignatures is the registry. Seeded with Tactical RMM / MeshCentral;
// add further classes (C2 panels, phishing kits, admin fabrics) as entries.
var sanInfraSignatures = []SANInfraSignature{
	{ID: "rmm", Label: "remote-management (Tactical RMM / MeshCentral)", Severity: "MEDIUM", AllOf: []string{"rmm.", "mesh."}},
}

// DetectorSANInfra builds the detector id for a SAN-infra signature.
func DetectorSANInfra(sigID string) string { return "tls.san-infra." + sigID + "@1" }

// sanLabelMatch reports whether pattern "foo." matches SAN s as a leading or
// interior label (wildcard prefix stripped, case-folded).
func sanLabelMatch(s, pattern string) bool {
	l := strings.ToLower(strings.TrimPrefix(strings.ToLower(s), "*."))
	return strings.HasPrefix(l, pattern) || strings.Contains(l, "."+pattern)
}

// matchSANInfra returns every registry signature whose AllOf patterns are all
// present in the SAN set.
func matchSANInfra(sans []string) []SANInfraSignature {
	var hit []SANInfraSignature
	for _, sig := range sanInfraSignatures {
		all := true
		for _, pat := range sig.AllOf {
			found := false
			for _, s := range sans {
				if sanLabelMatch(s, pat) {
					found = true
					break
				}
			}
			if !found {
				all = false
				break
			}
		}
		if all {
			hit = append(hit, sig)
		}
	}
	return hit
}

// DetectorThreatFox flags an asset IP catalogued in abuse.ch ThreatFox as
// confirmed malicious infrastructure (intelligence, not a lead).
const DetectorThreatFox = "intel.threatfox-ioc@1"

// DetectorBannerCVE is the detector id for NVD-range CVE leads on banners.
const DetectorBannerCVE = "component.banner-nvd-range@1"

// DetectorDatastore is the detector id for open or default-credential datastores.
const DetectorDatastore = "datastore.unauthenticated@1"

func hostPort(ip string, port int) string { return net.JoinHostPort(ip, fmt.Sprint(port)) }

// leakSignature is the body pattern retest looks for to decide whether an
// exposed path is still served.
func leakSignature(l LeakFinding) string {
	switch l.Kind {
	case "exposed-vcs":
		return "repositoryformatversion"
	case "server-status":
		return "Scoreboard"
	case "exposed-dotenv":
		if keys := dotenvKeys(l.Evidence); len(keys) > 0 {
			return keys[0] + "="
		}
	}
	return ""
}

// envKeyRe is the shape of a dotenv key. Key names come from the target, so
// anything else is dropped before it reaches a signature or a command.
var envKeyRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)

// dotenvKeys extracts the key names from redactEnv's evidence
// ("N keys [A, B] (values redacted)").
func dotenvKeys(ev string) []string {
	i, j := strings.IndexByte(ev, '['), strings.IndexByte(ev, ']')
	if i < 0 || j < i {
		return nil
	}
	var keys []string
	for _, k := range strings.Split(ev[i+1:j], ",") {
		if k = strings.TrimSpace(k); envKeyRe.MatchString(k) {
			keys = append(keys, k)
		}
	}
	return keys
}

var leakTitles = map[string]string{
	"exposed-vcs":     "Exposed path: .git repository metadata",
	"exposed-dotenv":  "Exposed path: .env environment file",
	"server-status":   "Exposed path: Apache server-status",
	"dir-listing":     "Exposed path: directory listing",
	"es-open-indices": "Unauthenticated Elasticsearch index listing",
	"redis-unauth":    "Unauthenticated Redis",
}

// LeakFindings converts leakcheck results into findings. HTTP leaks carry a
// body-contains probe so `report --retest` re-verifies them; datastore leaks
// are rechecked by re-running leakcheck.
func LeakFindings(ls []LeakFinding) []finding.Finding {
	var out []finding.Finding
	for _, l := range ls {
		title, ok := leakTitles[l.Kind]
		if !ok {
			continue // banners and unknown kinds are inventory, not findings
		}
		f := finding.Finding{
			ID:             FamilyLeak + hostPort(l.IP, l.Port) + "-" + l.Kind,
			Title:          title,
			Host:           hostPort(l.IP, l.Port),
			Severity:       "MEDIUM",
			Confidence:     "High",
			Validation:     "behavior-confirmed",
			DiscoveredFrom: "network sweep (leakcheck)",
			ProbeKind:      "manual",
		}
		ev := l.Evidence
		switch l.Kind {
		case "exposed-dotenv":
			// A reachable .env serves live credentials — HIGH, not MEDIUM.
			f.Severity = "HIGH"
			if keys := dotenvKeys(l.Evidence); len(keys) > 0 {
				ev += "\n[x] credential-like keys exposed (values redacted): " + strings.Join(keys, ", ")
			}
		case "exposed-vcs":
			// A reachable .git exposes full source and history, routinely with
			// secrets in past commits — HIGH.
			f.Severity = "HIGH"
			ev += "\n[x] version-control metadata exposed: source and commit history retrievable"
		case "redis-unauth", "es-open-indices":
			f.DetectorID = DetectorDatastore
			f.Severity = "HIGH"
			ev += "\n[x] unauthenticated datastore access"
		}
		if l.URL != "" {
			f.Host = l.URL
			if sig := leakSignature(l); sig != "" {
				f.ProbeKind, f.ProbeURL, f.ProbeArg = "body-contains", l.URL, sig
				// target-derived values: quoted so the printed command is safe to paste
				f.EvidenceCmd = "curl -s " + netsec.ShellQuote(l.URL) + " | grep -c " + netsec.ShellQuote(sig)
				f.ExpectedOpen = sig
			}
		}
		f.ObservedEvidence = ev
		finding.Classify(&f)
		out = append(out, f)
	}
	return out
}

// DBFindings converts dbcheck results into findings: only datastores that are
// open or accept a vendor default credential are findings.
func DBFindings(rs []DBResult) []finding.Finding {
	var out []finding.Finding
	for _, r := range rs {
		if !r.critical() {
			continue
		}
		title := fmt.Sprintf("Unauthenticated %s", r.Service)
		marker := "[x] unauthenticated datastore access"
		if r.Status == "DEFAULT-CRED" {
			title = fmt.Sprintf("%s accepts a vendor default credential", r.Service)
			marker = "[x] vendor default credential accepted (value not recorded)"
		}
		f := finding.Finding{
			ID:               FamilyDB + hostPort(r.IP, r.Port),
			Title:            title,
			Host:             hostPort(r.IP, r.Port),
			Severity:         "HIGH",
			Confidence:       "High",
			Validation:       "behavior-confirmed",
			DetectorID:       DetectorDatastore,
			DiscoveredFrom:   "network sweep (dbcheck)",
			ProbeKind:        "manual",
			ObservedEvidence: r.Status + ": " + r.Detail + "\n" + marker,
		}
		finding.Classify(&f)
		out = append(out, f)
	}
	return out
}

// ServiceMatch is one observed service and the CVE candidates its banner
// version matched.
type ServiceMatch struct {
	Obs   Observation
	Cands []intel.Candidate
}

// CVEFindings turns each matched service into one lead, the same shape as the
// app engine's OSV component leads: banner versions are leads to confirm, never
// confirmed vulnerabilities, because distros backport fixes behind unchanged
// version strings. KEV-listed CVEs sort first and are marked in the evidence.
func CVEFindings(ms []ServiceMatch, kev map[string]bool) []finding.Finding {
	var out []finding.Finding
	for _, m := range ms {
		if len(m.Cands) == 0 {
			continue
		}
		o, cs := m.Obs, append([]intel.Candidate(nil), m.Cands...)
		sort.SliceStable(cs, func(i, j int) bool {
			if kev[cs[i].CVE] != kev[cs[j].CVE] {
				return kev[cs[i].CVE]
			}
			if cs[i].Score != cs[j].Score {
				return cs[i].Score > cs[j].Score
			}
			return cs[i].CVE < cs[j].CVE
		})
		var ids, kevIDs, lines []string
		for _, c := range cs {
			ids = append(ids, c.CVE)
			mark := "   "
			if kev[c.CVE] {
				mark = "KEV"
				kevIDs = append(kevIDs, c.CVE)
			}
			lines = append(lines, fmt.Sprintf("%s %s cvss=%.1f epss=%.3f", mark, c.CVE, c.ScoreTerms["cvss"], c.ScoreTerms["epss"]))
		}
		hp := hostPort(o.IP, o.Port)
		ev := fmt.Sprintf("banner version %s %s on %s\n%s", o.Product, o.Version, hp, strings.Join(lines, "\n"))
		if len(kevIDs) > 0 {
			ev += "\n[x] CISA KEV (exploited in the wild): " + strings.Join(kevIDs, ", ")
		}
		f := finding.Finding{
			ID: FamilyCVE + hp,
			Title: fmt.Sprintf("Potentially vulnerable %s version %s — manual validation required (%d CVEs correlate via NVD ranges)",
				o.Product, o.Version, len(ids)),
			Host:       hp,
			Severity:   "MEDIUM",
			Confidence: "Low",
			Validation: "version-inferred",
			DetectorID: DetectorBannerCVE,
			ImpactText: fmt.Sprintf("The %s version is inferred from the service banner. NVD lists %d CVEs whose affected range includes %s, but this does NOT establish that the host runs the vulnerable build: distributions backport fixes without changing the upstream version. Treat as a lead for manual validation.",
				o.Product, len(ids), o.Version),
			CVEs:             ids,
			ProbeKind:        "manual",
			DiscoveredFrom:   "network sweep (cvematch)",
			ObservedEvidence: ev,
		}
		finding.Classify(&f)
		f.References = append(f.References, "Remediation: upgrade to a fixed release and confirm the running build. Hiding the version banner is not remediation.")
		out = append(out, f)
	}
	return out
}

// C2Findings turns TLS enrichment into malicious-infrastructure findings, using
// only data already collected (the cert SANs) plus any JARM a deep/tlsx pass
// populated, cross-referenced with the cached C2-JARM feed (db; nil when the
// feed was never fetched). Two detectors:
//   - a JARM that matches a known-C2 framework (Cobalt Strike, Sliver, …);
//   - a default-certificate rmm.*+mesh.* SAN triad (Tactical RMM / MeshCentral).
//
// Both are leads, not confirmed compromise: a JARM collision or a legitimately
// operated RMM can produce them, so severity is MEDIUM and validation is
// config-inferred — a flag to investigate the host's purpose, never an
// assertion that it is attacker infrastructure.
func C2Findings(obs []Observation, db map[string]string, tfdb map[string][]TFIoc) []finding.Finding {
	var out []finding.Finding
	tfSeen := map[string]bool{} // one ThreatFox finding per IP, not per port
	for _, o := range obs {
		hp := hostPort(o.IP, o.Port)
		// ThreatFox: a confirmed-malicious IOC on the asset IP — intelligence,
		// keyed by IP (works even without TLS on this observation).
		if label := ThreatFoxMatch(tfdb, o.IP); label != "" && !tfSeen[o.IP] {
			tfSeen[o.IP] = true
			f := finding.Finding{
				ID:               FamilyC2TF + o.IP,
				Title:            fmt.Sprintf("Asset IP catalogued in abuse.ch ThreatFox as malicious (%s)", label),
				Host:             o.IP,
				Severity:         "HIGH",
				Confidence:       "High",
				Validation:       "intel-confirmed",
				DetectorID:       DetectorThreatFox,
				DiscoveredFrom:   "network sweep (feed threatfox)",
				ProbeKind:        "manual",
				ObservedEvidence: fmt.Sprintf("%s appears in abuse.ch ThreatFox as %s", o.IP, label),
				ImpactText:       fmt.Sprintf("abuse.ch ThreatFox catalogues %s as malicious infrastructure (%s). If this is a production asset, treat as a possible compromise or hijack and investigate; if the address was reassigned to you, request delisting after confirming it is clean.", o.IP, label),
			}
			finding.Classify(&f)
			f.Capabilities = append(f.Capabilities, "confirmed-malicious-ioc")
			out = append(out, f)
		}
		if o.TLS == nil {
			continue
		}
		if tool := C2JARMMatch(db, o.TLS.JARM); tool != "" {
			f := finding.Finding{
				ID:               FamilyC2JARM + hp,
				Title:            fmt.Sprintf("TLS JARM matches known C2 framework (%s)", tool),
				Host:             hp,
				Severity:         "MEDIUM",
				Confidence:       "Medium",
				Validation:       "config-inferred",
				DetectorID:       DetectorC2JARM,
				DiscoveredFrom:   "network sweep (enrich JARM)",
				ProbeKind:        "manual",
				ObservedEvidence: fmt.Sprintf("JARM %s on %s matches the %s install signature (C2-JARM feed)", o.TLS.JARM, hp, tool),
				ImpactText:       fmt.Sprintf("The TLS server fingerprint (JARM) equals the one the %s install produces. JARM survives a certificate swap, so this is a strong lead that %s is running %s — but a JARM collision or a legitimately operated instance can also match. Confirm the host's purpose before treating it as malicious infrastructure.", tool, hp, tool),
			}
			finding.Classify(&f)
			f.Capabilities = append(f.Capabilities, "c2-infrastructure-lead")
			out = append(out, f)
		}
		for _, sig := range matchSANInfra(o.TLS.SANs) {
			f := finding.Finding{
				ID:               FamilyC2SAN + hp + "-" + sig.ID,
				Title:            fmt.Sprintf("TLS certificate SAN matches %s infrastructure", sig.Label),
				Host:             hp,
				Severity:         sig.Severity,
				Confidence:       "High",
				Validation:       "config-inferred",
				DetectorID:       DetectorSANInfra(sig.ID),
				DiscoveredFrom:   "network sweep (enrich default-cert SAN)",
				ProbeKind:        "manual",
				ObservedEvidence: fmt.Sprintf("default-certificate SAN set matches the %s signature [%s]: %s", sig.Label, strings.Join(sig.AllOf, "+"), strings.Join(o.TLS.SANs, ", ")),
				ImpactText:       fmt.Sprintf("A bare IP serving a certificate whose SANs match the %s signature exposes that infrastructure class, and is the exact pivot Shodan/Censys/Hunt.io use to fingerprint it from an IP with no domain supplied. Restrict the service to a VPN/allowlist and confirm the deployment is authorized.", sig.Label),
			}
			finding.Classify(&f)
			f.Capabilities = append(f.Capabilities, "infra-fingerprint:"+sig.ID)
			out = append(out, f)
		}
	}
	return out
}

// SyncC2Findings writes the threat-signal findings, closing stale ones ONLY
// within detectors that had input this run. The SAN detector always has input
// when enrich ran (SANs are read from the observations), so its sub-family is
// always synced. The JARM and ThreatFox detectors depend on a feed cache: when
// that cache is absent (jarmDB / tfDB nil — never fetched, or failed to parse),
// their sub-family is NOT synced, so a previously-open match is never silently
// closed as mitigated on a run that simply lacked the feed (no fail-open drift).
func SyncC2Findings(wd string, jarmDB map[string]string, tfDB map[string][]TFIoc, fs []finding.Finding) (SyncResult, error) {
	buckets := map[string][]finding.Finding{}
	for _, f := range fs {
		switch {
		case strings.HasPrefix(f.ID, FamilyC2JARM):
			buckets[FamilyC2JARM] = append(buckets[FamilyC2JARM], f)
		case strings.HasPrefix(f.ID, FamilyC2SAN):
			buckets[FamilyC2SAN] = append(buckets[FamilyC2SAN], f)
		case strings.HasPrefix(f.ID, FamilyC2TF):
			buckets[FamilyC2TF] = append(buckets[FamilyC2TF], f)
		}
	}
	var agg SyncResult
	add := func(r SyncResult) {
		agg.Opened += r.Opened
		agg.Updated += r.Updated
		agg.Regressed += r.Regressed
		agg.Closed += r.Closed
	}
	// SAN: always evaluated when enrich ran.
	r, err := SyncFindings(wd, FamilyC2SAN, buckets[FamilyC2SAN])
	if err != nil {
		return agg, err
	}
	add(r)
	// JARM: only when the C2-JARM feed is loaded.
	if jarmDB != nil {
		if r, err = SyncFindings(wd, FamilyC2JARM, buckets[FamilyC2JARM]); err != nil {
			return agg, err
		}
		add(r)
	}
	// ThreatFox: only when the feed is loaded.
	if tfDB != nil {
		if r, err = SyncFindings(wd, FamilyC2TF, buckets[FamilyC2TF]); err != nil {
			return agg, err
		}
		add(r)
	}
	return agg, nil
}

// SyncResult counts what a sync changed.
type SyncResult struct{ Opened, Updated, Regressed, Closed int }

// SyncFindings writes one family of findings into the workdir. Findings keep
// their first-seen time, history, and any human decision (accepted, manual).
// A finding of the family that the new set no longer contains is closed as
// mitigated; one that returns after being mitigated is reopened as a
// regression — the same transitions `report --retest` applies.
func SyncFindings(wd, family string, fs []finding.Finding) (SyncResult, error) {
	var res SyncResult
	existing := map[string]finding.Finding{}
	for _, f := range finding.LoadWorkFindings(wd) {
		if strings.HasPrefix(f.ID, family) {
			existing[f.ID] = f
		}
	}
	now := finding.NowRFC()
	seen := map[string]bool{}
	for _, f := range fs {
		seen[f.ID] = true
		old, ok := existing[f.ID]
		if !ok {
			res.Opened++
			if err := finding.AddFinding(wd, f); err != nil {
				return res, err
			}
			continue
		}
		f.FirstSeen, f.RetestHistory, f.FixedAt, f.RegressedAt = old.FirstSeen, old.RetestHistory, old.FixedAt, old.RegressedAt
		switch old.Status {
		case "accepted", "manual":
			f.Status = old.Status
			res.Updated++
		case "mitigated":
			f.Status, f.RegressedAt = "open", now
			f.RetestHistory = append(f.RetestHistory, map[string]string{
				"date": now, "disposition": "REGRESSED", "change": "↑ regressed",
				"retest_evidence": "observed again by a network re-run", "prev_status": old.Status,
			})
			res.Regressed++
		default:
			f.Status = "open"
			res.Updated++
		}
		if err := finding.AddFinding(wd, f); err != nil {
			return res, err
		}
	}
	for id, old := range existing {
		if seen[id] || old.Status == "mitigated" || old.Status == "accepted" {
			continue
		}
		prev := old.Status
		old.Status, old.FixedAt = "mitigated", now
		old.RetestHistory = append(old.RetestHistory, map[string]string{
			"date": now, "disposition": "FIXED", "change": "✓ fixed",
			"retest_evidence": "no longer produced by a network re-run", "prev_status": prev,
		})
		res.Closed++
		if err := finding.AddFinding(wd, old); err != nil {
			return res, err
		}
	}
	return res, nil
}

// String renders a one-line summary.
func (r SyncResult) String() string {
	return fmt.Sprintf("%d new, %d updated, %d regressed, %d closed", r.Opened, r.Updated, r.Regressed, r.Closed)
}
