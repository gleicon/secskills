# Changelog

## [0.37.0] - 2026-12-18

### Added

- **IP → owner attribution on ASN/CIDR sweeps.** `enrich` now records, per
  observation, the reverse-DNS name (`ptr`) and the default-certificate identity
  (TLS CommonName + SANs, read empty-SNI). On a raw IP sweep this names the
  tenant that owns each address — the step that turns "6 open Redis" into "whose
  Redis". Both are read-only single exchanges.
- **`secskills export --format hosts`** — a per-IP line inventory
  (`ip, ptr, tls_cn, tls_sans, product, open_ports, findings, owner`) that joins
  observations with findings and attributes an owner from the certificate (CN,
  else a hostname-shaped SAN, else PTR; default/placeholder certs ignored).
  Findings-bearing hosts sort first. Built for engagement hand-off. Host-
  controlled cells (cert CN/SAN, PTR, banner) are guarded against CSV formula
  injection (leading `= + - @` tab/CR neutralized) so the export opens safely in
  a spreadsheet.
- **PostgreSQL checker in `dbcheck`.** Native v3 startup-protocol probe: detects
  no-auth/`trust` (OPEN-NOAUTH), tests default credentials over cleartext and
  md5, and reports SCRAM-SHA-256 as auth-enforced (not default-cred tested). No
  external client, no query issued — the handshake only. Closes the previous
  "no checker for service" gap on port 5432.

## [0.36.0] - 2026-12-05

### Added

- **C2 / malicious-infrastructure signal detection.** Scanning a surface now
  tells you whether an asset emits malicious signals, not just which ports and
  versions it exposes.
  - `secskills feed c2jarm` caches the open cedowens/C2-JARM signature list
    (JARM TLS fingerprint → C2 framework: Cobalt Strike, Sliver, Mythic,
    Metasploit, Merlin, …), delta-tracked like `feed kev`.
  - `secskills feed threatfox --ip <csv>` looks IPs up in abuse.ch ThreatFox
    (full-history `search_ioc`) and caches confirmed-malicious IOCs.
  - `enrich` emits a new finding family `NET-C2-`, synced like every other
    family: `tls.jarm-c2-match@1` (JARM equals a known-C2 signature — MEDIUM
    lead), `tls.san-infra.<id>@1` (default-certificate SAN matches an
    infrastructure signature — MEDIUM), and `intel.threatfox-ioc@1` (asset IP
    catalogued in ThreatFox — HIGH, intelligence-confirmed). The sync is
    fail-closed: a detector's stale findings are closed only on a run that had
    its input (JARM/ThreatFox findings are never auto-closed when the feed cache
    is absent), so a missing feed can never produce a false all-clear.
- **SAN-infra signature registry.** Default-certificate SAN fingerprints are a
  data-driven registry (`sanInfraSignatures`), not a hardcoded rule. Tactical
  RMM / MeshCentral (`rmm.`+`mesh.`) is the seeded entry; new classes are added
  as registry entries.
- `probe.TLSInfo.JARM` field (populated by a deep/tlsx pass; excluded from the
  observation content hash — it is enrichment, not identity).
- `fetch.HTTPDoHeaders` — throttled request with caller-supplied headers (used
  for the abuse.ch `Auth-Key`), which are never logged.

### Security

- **Credentials live in a homedir config, never in source.** The abuse.ch
  Auth-Key resolves from `~/.secskills/config.json` (`abusech_key`, create it at
  mode 0600) with `SECSKILLS_ABUSECH_KEY` as an optional override. The key is
  never written to a finding, cache, delta, report, or log.

## [0.35.1] - 2026-11-25

### Changed

- **No routable IPs in test scaffolding.** The oversized-block golden input moved
  from `203.0.0.0/16` (routable APNIC space) to `198.18.0.0/15` (RFC 2544
  benchmarking, non-routable). Repo now ships only RFC 5737 documentation
  addresses, special-use reserved blocks used as SSRF-guard constants, and
  `example.*` hostnames — no real IPs, domains, or engagement data anywhere.

## [0.35.0] - 2026-11-25

### Added

- **App-layer framework/runtime leads (`tech.framework-cve-lead@1`).** `test`
  now recognizes frameworks and runtimes and, for a runtime whose patch level is
  not on the wire, emits a LOW `version-inferred` lead — notably a `JSESSIONID`
  Java servlet surface, which names the runtime-CVE risk (e.g. an unpatched
  OpenJDK) that a banner scan cannot attribute. Leads are confirmations to make
  host-side, never confirmed findings. Catalog-driven via a new `cve_lead_note`
  field in `data/fingerprints.json`.

### Fixed

- **Run-id collisions dropped runs.** `RunID` was `date-HHMM-<hash>`; two saves
  in the same second with the same finding count collided and one run file
  overwrote the other, so `findings list` intermittently lost a line (a CI
  flake). `RunID` now mixes in nanoseconds and random bytes, and `WriteRun`
  retries if a file already exists, so runs never overwrite.


## [0.34.0] - 2026-11-23

### Fixed

- **Overlapping announced prefixes were swept repeatedly.** A RIPE/IRR ASN
  lookup returns nested prefixes (a /21 and the /22, /23, /24 inside it), so a
  host in the overlap was scanned once per covering prefix — observed ~3.6× on a
  real ASN, multiplying scan and `enrich` traffic on the operator's own network.
  `ResolveASNPrefixes` now collapses prefixes to their outermost cover before
  sweeping, and prints the before/after count.
- **Observation reads could double-count.** `probe.Load` now dedupes by
  `ip:port` (first occurrence), so a resumable re-run or residual overlap no
  longer inflates counts or re-banners the same service.
- **Exposed `.git` and `.env` were rated MEDIUM.** A reachable `.env` (live
  credentials) and `.git` (source + commit history) are now HIGH — the severity
  rubric, `LeakFindings`, and the validated-primitive gate all agree, so they are
  not demoted.

### Changed

- **`cvematch` caps CVE leads per service** to KEV-listed (always kept) plus the
  top non-KEV by score (`--max-cves`, default 10), so one service matching
  hundreds of version ranges no longer buries confirmed leaks or bloats the
  report. Pass `--max-cves 0` for all.
- **Wider `cpeVendor` map:** postgresql, redis, mongodb, elasticsearch, dovecot,
  haproxy, lighttpd, tomcat, jetty now resolve to NVD ranges for CVE leads
  (datastore *exposure* is still caught separately by leakcheck/dbcheck).


## [0.33.4] - 2026-11-18

### Fixed

- **Report output order varied between runs.** Tallies with equal counts
  (systemic issues, top products, the subdomain signal line, root-cause groups,
  EPSS scores) were ordered by Go's random map iteration, so the same findings
  could render differently; CI caught it on Linux. Ties now sort by name.
- **`plan` could put equal-size prefixes in different shards on each run.**
  Shard assignment is now deterministic.


## [0.33.3] - 2026-11-18

### Changed

- Dependencies: `golang.org/x/net` 0.63.0.
- `AGENTS.md` matches the CLI: network commands take the block as the target, the
  gate rule lists every target-touching command, and the MCP tool list includes
  `recipes_get`.


## [0.33.2] - 2026-11-16

### Changed

- **Skills drive the binary.** All nine skills now call `secskills` commands
  instead of telling the agent to source shell helpers, and point to the
  playbooks at their real path (`thirdparty/`). The discover skill covers network
  blocks; the sandbox skill says what the binary does and prints the report target.
- **Specs describe what is built.** `SPEC.md` is rewritten from the original
  skill-package plan to the engine as built.
- **Docs are accurate.** The README, `SECURITY.md`, `EVIDENCE-POLICY.md`,
  `docs/architecture.md`, `docs/reporting.md`, `lib/authz-gate.md`,
  `lib/osint-sources.md`, `lib/report-template.md`, and the opencode command are
  updated. `docs/reporting.md` no longer contradicts itself about CVSS: findings
  carry a computed 3.1 vector.
- `secskills sandbox` prints the target name to pass to `report`.

### Removed

- Shell helpers duplicated by the binary: `lib/safety.sh`, `lib/throttle.sh`,
  `lib/tldt.sh`, `lib/findings-store.sh`, and `tools/doctor.sh`.
- `manifest.json`: nothing read it, and it had drifted from the code.
- Unreachable code: the evidence-state transition table (states are derived from
  validation, and nothing enforced transitions), three evidence states nothing
  produced, two unused type aliases, and five unused functions.


## [0.33.1] - 2026-11-14

### Security

- **Reproduction commands quote target-derived values.** The command stored with
  an exposed-path finding joined the URL and an `.env` key name into a shell
  string without quoting. Both come from the target, so a hostile server could
  plant `$(…)` in a command shown in reports for a person to paste. secskills
  never executes these commands. They are now quoted with `ShellQuote`, and
  dotenv key names that aren't plain identifiers are dropped. The OSV planner's
  reproduction command, whose version string comes from a fingerprint, is quoted
  the same way.


## [0.33.0] - 2026-11-14

Network mode — scanning an ASN or CIDR you own — is now part of the main
assessment pipeline instead of a separate product.

### Changed

- **Network results are ordinary findings.** `leakcheck`, `dbcheck`, and
  `cvematch` write findings with stable IDs (`NET-LEAK-…`, `NET-DB-…`,
  `NET-CVE-…`) into the block's workdir and save a run. `report`, `report
  --retest`, `tickets`, `export`, `override`, `attest`, and `watch` now work on a
  block. Severity follows the main rubric:
  - exposed paths are MEDIUM, or potential HIGH when an `.env` exposes credential-like keys;
  - unauthenticated or default-credential datastores are HIGH;
  - CVE leads are LOW, or MEDIUM when a listed CVE is in CISA KEV.
- **One CVE lead per service.** `cvematch` produces one finding per service,
  listing its CVEs (KEV first, then EPSS score), instead of one row per host and CVE.
- **Re-runs replace `lifecycle`.** A re-run updates findings in place, closes a
  finding it no longer produces as mitigated, and reopens a returning one as
  regressed. `accepted` and `manual` decisions are kept.
- **The block is the target.** Network commands take the block as a positional
  argument (`secskills cvematch 203.0.113.0/24`), like app commands; `--workdir`
  still reads a carried capture.
- **The main report covers blocks.** It adds a network inventory section (hosts,
  services, reachable datastores), and its executive summary describes the sweep
  for a block.
- **Renamed** "exposure mode" to "network mode": `docs/network.md`, `SPEC-NETWORK.md`.
- `deploy/process.sh` runs `findings import`, `cvematch`, and the report; set
  `BLOCK` to name the block.

### Added

- `secskills findings set --target T --id ID --status open|accepted|manual --note …`
  changes one finding's status and records the change in its history.
- `secskills findings import <block>` turns captured `leaks.jsonl` and
  `dbcheck.jsonl` into findings, for workdirs merged from several capture machines.

### Removed

These were built for a multi-tenant hosted service that secskills does not have.

- `deliver`, `notify`, `fleet`, `precision`, and `token`: per-tenant feeds,
  alert latency checks, cross-tenant aggregates, the labelled-precision gate, and
  signed scope tokens for unattended workers.
- `match`, `kprobe`, and the distro-state matcher: replay of one CVE fixture and
  two kernel-path probes specific to it.
- `lifecycle` (replaced by re-runs and `findings set`) and `prefix-report`
  (replaced by the main report).

### Fixed

- **Report rendering contacted the target.** The edge map section fetched the
  target's home page and favicon on every `report --render/--html/--pdf`, with no
  authorization gate. `test` now records the edge fingerprint in the workdir, and
  the report reads it. A unit test forbids every outbound connection while
  rendering.
- Findings stores for targets containing `/` (CIDR blocks) were created as nested
  directories.


## [0.32.1] - 2026-11-13

### Changed

- **Retracted v0.31.0, v0.31.1, v0.31.2 and v0.32.0.** The repository history
  was rewritten to remove third-party organization names and domains: assessed
  targets, an employer, and real domains used as placeholders. Examples now use
  `example.*` names and documentation IP ranges. The source behind those four tags
  changed in the rewrite, so Go tooling skips them; use v0.32.1 or later. Code
  behaviour is the same as v0.32.0.
- **Go 1.27.4 minimum** (`go 1.27.4` in `go.mod`), for current security
  fixes. CI and release binaries build with it, and older Go toolchains switch
  to it automatically.
- Dependencies: `golang.org/x/net` 0.62.0; GitHub Actions `checkout` v7,
  `setup-go` v7, `configure-pages` v6, `deploy-pages` v5, `upload-pages-artifact` v5.


## [0.32.0] - 2026-11-13

### Changed

- **`secskills doctor` exit code.** It exits `1` only when the selected mode
  can't run (`--mode sandbox` without docker). It used to fail whenever
  `curl`, `dig`, `jq`, `python3` or `git` was missing, though the binary uses none
  of them. Those tools are now the `skills` tier, used by the agent skills and
  `lib/` helpers. `tools/doctor.sh` behaves the same way.
- `secskills help` lists the real MCP tool set, links to the website, and says
  where the workdir lives.
- The docs describe what exists, not what's planned. Removed `roadmap.md`,
  `PROGRESS.md` (a build log of "next" notes) and `IMPORT.md` (a planning map).
  `SPEC-EXPOSURE.md` is now a design record of what's built: unbuilt feed sources,
  LLM extraction, MCP finding tools, phases, open questions and the watchlist are
  gone; requirement and decision IDs cited in code are kept. Code comments no
  longer promise future work.
- README, `INSTALL.md`, `docs/usage.md`, `docs/getting-started.md`, the coverage
  matrix, `AGENTS.md`, `ADAPTERS.md`, the doctor and discover skills, and the
  website now match the CLI: release binaries, plugin marketplace, exposure-mode
  commands, test profiles, where flags can go, files and environment.

### Fixed

- `docs/getting-started.md` showed `sandbox` without the required `--confirm`.
- The coverage matrix said CVSS was a band only; full CVSS 3.1 vectors exist.

## [0.31.2] - 2026-11-13

### Added

- Website at <https://gleicon.github.io/secskills/> covering install (go install, checksummed
  binaries, agents), usage, common cases, and the safety model. Built from `site/` with
  `python3 site/build.py`, no dependencies, and deployed by the pages workflow.
- Claude Code marketplace manifest. Install with
  `claude plugin marketplace add gleicon/secskills` and then
  `claude plugin install secskills@secskills`.
- `secskills help` now lists the 15 exposure-mode commands. They worked before but were not
  listed.

### Fixed

- `.claude-plugin/plugin.json` failed plugin validation because `author` must be an object.
- Plugin manifest versions were stuck at 0.3.0. The release workflow now fails if they don't
  match the tag.

### Security

- Workdirs moved out of shared temp space. They were a predictable
  `$TMPDIR/secskills-<target>` path created `0755`. On a shared host another user could
  pre-create that path, or a symlink, and read or redirect the evidence. The default is now
  `<user cache dir>/secskills/<target>` (`~/.cache` on Linux, `~/Library/Caches` on macOS),
  created `0700`. A workdir that is a symlink, isn't a directory, or is owned by another
  user is refused, and a looser mode is tightened to `0700`. `scope.txt` is written `0600`.
  **Behaviour change:** existing workdirs under `$TMPDIR` aren't migrated. Retests and
  reports that need one should set `SECSKILLS_WORKDIR` to the old path.
- `SECURITY.md`: reports stay private and a person handles each one. There is no automated
  intake.

### Maintenance

- Dependabot for Go modules and GitHub Actions.
- CI checks that the website builds.

## [0.31.1] - 2026-11-13

### Fixed

- `TestMPTCPCapableAgainstPlainListener` failed on Linux. Since Go 1.24, `net.Listen`
  opens MPTCP listeners by default there, so the test's "plain" listener was MPTCP and
  the probe was right to say so. The test now opts out of MPTCP explicitly. The probe
  itself is unchanged. This failure blocked the v0.31.0 release build, so v0.31.0 has a
  tag but no binaries; use 0.31.1.

### Install

```sh
go install github.com/gleicon/secskills/cmd/secskills@v0.31.1
```

Everything else is as listed under 0.31.0.

## [0.31.0] - 2026-11-13

### Install

```sh
go install github.com/gleicon/secskills/cmd/secskills@v0.31.0
```

Or download a static binary for linux/darwin/windows from this release and check it against
`SHA256SUMS`.

### Changed

- **Standard Go layout.** The CLI lives in `cmd/secskills`, which only parses flags and
  wires commands. The logic moved into packages under `internal/`: `engine`, `exposure`,
  `finding`, `report`, `scope`, `fetch`, `netsec`, `kb`, `tooling`, `mcp`, `workspace`,
  `jsonl` and `textutil`. Embedded assets live in the root `secskills` package. Command
  behaviour and output are unchanged; the golden suite checks this.
- **Version stamping.** Set the version with `-X github.com/gleicon/secskills.Version=…`
  (it was `-X main.version=…`).
- **`make install`** now runs `go install ./cmd/secskills`. `make dist` adds darwin/amd64
  and windows/amd64 builds and writes `SHA256SUMS`.
- **Neutral naming.** The ASN/CIDR pipeline is now "exposure mode" (`SPEC-EXPOSURE.md`,
  `docs/exposure.md`). Examples use documentation ranges (AS64500, 203.0.113.0/24).

### Security

- **Credentialed requests verify TLS.** `test --auth-token/--cookie/--auth-header`
  credentials were sent through the probe client, which skips certificate checks, so an
  attacker on the network path could capture them. Credentialed checks now use a verifying
  client. For self-signed targets, opt in with `--insecure-auth`. **Behaviour change:**
  without the flag, credentialed checks against a host with an invalid certificate now fail.
- **Secret redaction fixed.** Evidence samples showed `password=[REDACTED] hunter2`: the
  label was added but the value stayed. Everything after a credential-like key is now
  masked, and so is a bare `Bearer <token>`.

### Fixed

- Network errors were reported as "HTTP 40" because a default worker count leaked into
  integer formatting.
- `lifecycle reconcile` output and the prefix report's service and CVE tie-breaks were
  printed in random order. Both are now deterministic.
- The binary did not build on Windows.
- Removed unused functions.

### Tests and CI

- Golden CLI suite (`cmd/secskills/cli_golden_test.go`): it builds the binary, runs it in a
  sandbox with no network, and compares the output for every command's help and flags,
  every authorization-gate refusal, MCP, the KB, conformance, measure, selftest, the
  exposure pipeline, scope tokens, and reports, tickets, SARIF, CycloneDX and attestation.
- New unit tests for the SSRF guard, shell quoting, untrusted-text neutralization, JSONL,
  MCP dispatch, SARIF/CycloneDX shape, run-attestation tamper detection, and TLS
  verification for credentialed requests.
- CI: gofmt, vet, race tests, staticcheck, `go install`, and cross-compilation. Pushing a
  `v*` tag builds and publishes the release.
