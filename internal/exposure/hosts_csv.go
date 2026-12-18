package exposure

import (
	"encoding/csv"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/gleicon/secskills/internal/finding"
	"github.com/gleicon/secskills/internal/probe"
)

// HostsCSV renders a per-IP line inventory for an ASN/CIDR engagement: one row
// per IP with its reverse-DNS name, default-certificate identity (CN/SAN),
// product banner, open ports, any findings, and a best-effort OWNER derived
// from the cert or PTR. This is what turns a raw IP sweep into an actionable,
// tenant-attributable hand-off. It reads enriched-observations.jsonl (the
// output of `enrich`, which populates PTR and the TLS cert), falling back to
// observations.jsonl when enrichment has not run.
func HostsCSV(wd string) (string, error) {
	obs, err := probe.Load(filepath.Join(wd, "enriched-observations.jsonl"))
	if err != nil || len(obs) == 0 {
		obs, err = probe.Load(filepath.Join(wd, "observations.jsonl"))
		if err != nil {
			return "", err
		}
	}

	type host struct {
		ptr, cn string
		sans    []string
		product string
		ports   map[int]bool
	}
	hosts := map[string]*host{}
	for _, o := range obs {
		h := hosts[o.IP]
		if h == nil {
			h = &host{ports: map[int]bool{}}
			hosts[o.IP] = h
		}
		if o.Port > 0 {
			h.ports[o.Port] = true
		}
		if o.PTR != "" && h.ptr == "" {
			h.ptr = o.PTR
		}
		if o.TLS != nil {
			if h.cn == "" {
				h.cn = o.TLS.Subject
			}
			if len(h.sans) == 0 {
				h.sans = o.TLS.SANs
			}
		}
		if o.Product != "" && h.product == "" {
			h.product = strings.TrimSpace(o.Product + " " + o.Version)
		}
	}

	// findings per IP (leak/db families carry host as ip:port).
	findByIP := map[string][]string{}
	for _, f := range finding.LoadWorkFindings(wd) {
		ip := f.Host
		if h, _, err := net.SplitHostPort(f.Host); err == nil {
			ip = h
		}
		findByIP[ip] = append(findByIP[ip], shortFindingLabel(f))
	}

	ips := make([]string, 0, len(hosts))
	for ip := range hosts {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		// IPs with findings first, then lexical.
		fi, fj := len(findByIP[ips[i]]) > 0, len(findByIP[ips[j]]) > 0
		if fi != fj {
			return fi
		}
		return ips[i] < ips[j]
	})

	var sb strings.Builder
	w := csv.NewWriter(&sb)
	w.Write([]string{"ip", "ptr", "tls_cn", "tls_sans", "product", "open_ports", "findings", "owner"})
	for _, ip := range ips {
		h := hosts[ip]
		ports := make([]int, 0, len(h.ports))
		for p := range h.ports {
			ports = append(ports, p)
		}
		sort.Ints(ports)
		var ps []string
		for _, p := range ports {
			ps = append(ps, strconv.Itoa(p))
		}
		// Every field below IP is derived from scanned-host data (cert CN/SAN,
		// PTR, banner), which the host owner controls — guard against CSV
		// formula injection in spreadsheet viewers.
		w.Write([]string{
			ip, csvSafe(dash(h.ptr)), csvSafe(dash(h.cn)), csvSafe(dash(strings.Join(h.sans, ";"))),
			csvSafe(dash(h.product)), strings.Join(ps, ","),
			csvSafe(dash(strings.Join(uniqSorted(findByIP[ip]), ";"))),
			csvSafe(ownerGuess(h.cn, h.sans, h.ptr)),
		})
	}
	w.Flush()
	return sb.String(), w.Error()
}

// ownerGuess attributes an IP to a tenant: the certificate CommonName if it is
// a real hostname, else the first hostname-shaped SAN, else the PTR. Default /
// placeholder certificates (Traefik, Cloudflare origin, hex blobs) are ignored.
func ownerGuess(cn string, sans []string, ptr string) string {
	if isRealHost(cn) {
		return strings.TrimPrefix(cn, "*.")
	}
	for _, s := range sans {
		if isRealHost(s) {
			return strings.TrimPrefix(s, "*.")
		}
	}
	if ptr != "" {
		return ptr
	}
	return "(unresolved)"
}

func isRealHost(s string) bool {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "*.")
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	for _, bad := range []string{"traefik", "cloudflare", "origin certificate", "default cert", "kubernetes", "localhost", "ingress", "acme"} {
		if strings.Contains(s, bad) {
			return false
		}
	}
	if net.ParseIP(s) != nil {
		return false
	}
	// reject hex-blob labels (e.g. Traefik default SANs)
	first := strings.SplitN(s, ".", 2)[0]
	if len(first) >= 24 && isHex(first) {
		return false
	}
	return true
}

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func shortFindingLabel(f finding.Finding) string {
	t := strings.ToLower(f.Title)
	switch {
	case strings.Contains(t, ".git"):
		return ".git"
	case strings.Contains(t, ".env"):
		return ".env"
	case strings.Contains(t, "redis"):
		return "redis-noauth"
	case strings.Contains(t, "server-status"):
		return "server-status"
	case strings.Contains(t, "directory listing"):
		return "dir-listing"
	case strings.Contains(t, "default credential"):
		return "default-cred"
	case strings.Contains(t, "unauthenticated"):
		return "unauth-datastore"
	}
	return f.Severity
}

// csvSafe neutralizes CSV formula injection: a cell beginning with a formula
// trigger (= + - @, tab, CR) is prefixed with a single quote so a spreadsheet
// renders it as text instead of evaluating it. Host-controlled fields (cert
// CN/SAN, PTR, banner) pass through here.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func uniqSorted(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
