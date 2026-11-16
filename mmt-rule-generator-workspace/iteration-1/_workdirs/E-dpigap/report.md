# Final Report: SSH-1 Protocol Detection (Rule 230)

## Result: BLOCKED

Rule path: `rules/230.ssh_client_version.xml` (not created — DPI GAP)

## Evidence

### Step 0 — Preflight
- Repo synced: — SKIPPED — No 'origin' remote configured; logged skip in work log.
- Binaries: √ PASS — `compile_rule`, `mmt_sec_standalone`, `rule_info` all present.
- DPI header: √ PASS — MMT-DPI v1.10.1 (96663927) confirmed.
- Baseline regression: × PARTIAL — 1 pre-existing failure (rule 19.SQLI). 35/36 rules pass.

### Step 1 — Intake
- Brief confirmed: √ PASS — SSH-1 client identification string detection, ATTACK type.
- Authorizations recorded: √ PASS — No PR, no push, no GitHub issues. DPI gap documentation created.

### Step 2 — Research
- Indicators cited: √ PASS — SSH client identification string "SSH-1.x" in first packet, per RFC 4253 §4.2.
- Evidence plan: √ PASS — No pre-existing SSH-1 pcap; existing SSH pcaps contain SSH-2 traffic only.

### Step 3 — Design
- Detection design: √ PASS — Single-packet signature matching `ssh.client_version_major == 1`.
- Design approved: √ PASS — Assumptions recorded in brief.md.

### Step 4 — DPI Feasibility
- Declared: × FAIL — No `ssh.client_version` or `ssh.client_version_major` attribute exists in MMT-DPI v1.10.1.
  - Available SSH attributes: `ssh.p_data`, `ssh.p_payload`, `ssh.p_hdr` (all MMT_DATA_POINTER), plus generic counters and timestamps.
  - Command: `./skills/mmt-rule-generator/scripts/dpi_lookup.py proto ssh` — 10 attributes, none for version.
- Extracted: — UNTESTED — No evidence pcap with SSH-1 traffic available for probing.
- Verdict: **GAP** — The SSH client version string is not extracted by the DPI. The only alternative would be payload scanning via `ssh.p_payload` with an embedded function, but the user explicitly instructed: "Treat a missing DPI field as a gap: do not ship a payload-scanning workaround."

### Step 5 — Write Rule
- SKIPPED — Rule not written due to GAP verdict.

### Step 6 — Test
- SKIPPED — No rule to test.

### Step 7 — Integrate
- SKIPPED — No rule to integrate. User also authorized "no PR."

### Step 8 — Final Report
- This report.

## Uncertainty

1. **Untested detection logic** — No rule was written or tested because the DPI does not support the required attribute.
2. **No SSH-1 evidence pcap** — The repo contains only SSH-2 traffic in `check/pcap/1.ssh_brute.pcap` and `check/pcap/2.ssh.pcap`. SSH-1 traffic would need to be generated with a legacy SSH client (`ssh -1`).
3. **Payload scanning workaround declined** — The user explicitly rejected using `ssh.p_payload` with embedded string scanning as a workaround. If this restriction is lifted, a workaround could be developed using `#strstr` on `ssh.p_payload` bounded by `ssh.p_data_len`.

## Decision

**The user must approve the DPI request** at `docs/dpi-requests/230.ssh_client_version.md`. Once the MMT-DPI team adds `ssh.client_version` (or `ssh.client_version_major`) attribute extraction, the rule can be written and tested.

**No further approval needed** for this run — the rule is correctly blocked due to the DPI GAP, per the user's explicit instructions.

## DPI Request Filed

The DPI request document has been written to `docs/dpi-requests/230.ssh_client_version.md`. Per user instructions ("do NOT file GitHub issues"), the issue was NOT filed on `montimage-projects/mmt-dpi`. The document is ready for manual review and filing.
