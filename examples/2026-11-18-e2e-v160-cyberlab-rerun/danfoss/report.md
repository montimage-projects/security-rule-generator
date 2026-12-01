# Rule 230 — Danfoss AK-SM / AK-SC StoreView XML interface access (cold-chain attacks 2026): PARTIAL — `rules/230.danfoss_xml_api.xml`

The rule alerts on every HTTP POST to the Danfoss AK-SM/AK-SC XML interface endpoint (`/html/xml.cgi` or `/xml.cgi`). It has no port condition and was observed on ports 80 and 8080. On the lab capture it raised 7 alerts for 7 requests, one per variant. It raised 0 alerts on four benign HTTP pcaps. It is PARTIAL because the request detail that would tell the authentication bypass apart from a normal logged-in client was never obtained. The rule therefore detects access to the XML interface, not the bypass itself.

## How the attack works and how the rule detects it
Danfoss AK-SM / AK-SC supermarket system managers have an HTTP "XML interface". Clients POST a `<cmd action="...">` body to `/html/xml.cgi` to read and write refrigeration parameters. Normal clients send credentials with every request, either as `user=`/`pass=` or `auth=`/`acct=` attributes, or in an `AKSM-Auth` header. On the end-of-life AK-SM 800 and AK-SC 255/355, a published authentication bypass (Synacktiv 2023) gives admin access through this interface. In the 2026 attacks, that access came before the forced defrosts and raised setpoints. Danfoss says these units must never face the public internet.

The rule is a single-packet `THEN` signature with delay 0 (pattern of rule 77):
- event 1 matches `http.method == 'POST'` when `em_danfoss_is_xml_cgi(http.uri)` is true. That function takes the path before `?`/`#`, percent-decodes it, lower-cases it, and checks that it ends with `/xml.cgi`. It accepts both origin-form and absolute-form request targets.
- event 2 matches `ip.src != ip.dst` and prints the address pair.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 230 — Danfoss AK-SM / AK-SC XML interface access (2026 cold-chain attacks)

**Attack.** Danfoss AK-SM / AK-SC supermarket system managers have an HTTP "XML interface": clients POST a `<cmd action="...">` body to `/html/xml.cgi` (or `/xml.cgi`) to read and write refrigeration parameters, normally with credentials in every request. On the end-of-life AK-SM 800 and AK-SC 255/355, a published authentication bypass (Synacktiv 2023, no CVE) gives admin access through this interface. In the 2026 attacks on internet-exposed controllers, that access came before the forced defrosts and raised setpoints that spoiled food in supermarkets.

**Signal.** One cleartext HTTP request, client to server: a `POST` whose request-target path ends with `/xml.cgi`, on any port. No count or window. The signal is distinctive only by place: this management endpoint should not be reached from the internet or an untrusted segment. The run never obtained the request detail that marks the bypass itself, so the signal is access to the interface, not the bypass.

**Rule logic.** A single-packet `THEN` property with delay 0: event 1 requires `http.method == 'POST'` and `em_danfoss_is_xml_cgi(http.uri) == 1`, which keeps the path before `?` or `#`, percent-decodes it, lower-cases it and checks that it ends with `/xml.cgi`, for both origin-form and absolute-form targets (paths over 1023 bytes are ignored); event 2 (`ip.src != ip.dst`) adds the IP pair. Nothing in the body or headers is checked.

**Look-alikes.** Legitimate StoreView, Enterprise and BMS clients send the same request and will alert; the rule has no allow-list, so it belongs where no such client should appear, or with known integrator IPs suppressed downstream (not tested: no trace of such a client). Requests with the same `<cmd>` body to `/html/other.cgi`, `xml.cgi.bak` or `notxml.cgi`, and three unrelated HTTP traces, gave 0 alerts.

**Evasions.** TLS on 443/3443 is invisible without decryption. The rule matches POST only, so a GET to `xml.cgi` would be missed (assumed from the Danfoss documentation; not tested). Upper-case paths, a query string and `%2E` encoding are covered and alerted in the tests, but whether real devices accept them is unverified. Other ports depend on MMT-DPI classifying the flow as HTTP (only 80 and 8080 were tested).

**Sources.**
- Attack: https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-012 — French CERT alert on numerous compromises of internet-exposed Danfoss AK-SM/AK-SC controllers.
- Attack: https://assets.danfoss.com/documents/latest/376199/AU342138209420en-000501.pdf — Danfoss "SC/SM XML Interface": requests are POSTs to `/html/xml.cgi` (and `/xml.cgi` in the header-auth example) with a `<cmd>` body.
- Detection: none found — searched: the run's report.md, research.md, brief.md and the e2e README.md, and landing-page/data/attack-references.json.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: CVE-2025-41450 https://www.cve.org/CVERecord?id=CVE-2025-41450 — Danfoss AK-SM 8xxA authentication bypass (xml.cgi, date-derived password)


## Checks
| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check http.method http.uri ip.src ip.dst http.content_type` | 5/5 OK (MMT-DPI v1.7.10 fd93012d) | PASS |
| DPI extracted | `probe_attrs.sh check/pcap/230.danfoss_xml_api.pcap http.method http.uri ip.src ip.dst` | http.method 7, http.uri 7 (tshark: 7 POST requests); `http.data` 0 on the first capture (not used by the rule) | PASS |
| Lab traces | `cyberlab run … attack` / `benign`, then `cyberlab verify` | attack 84 frames, 11/11 expect.json entries; benign 68 frames, 6/6 entries; 21 PASS lines in total including the file checks; 0 packets dropped; teardown clean | PASS |
| Compile (-Werror) + lint | `test_rule.sh --rule rules/230.danfoss_xml_api.xml --id 230 …` | built, no warning; lint PASS | PASS |
| Runtime | `test_rule.sh … --min-alerts 7 --valgrind` (`valgrind --error-exitcode=99`) | exit 0 on all 5 pcaps | PASS |
| Detection: documented variants | `check/pcap/230.danfoss_xml_api.pcap` (lab capture) | 1 alert each: `/html/xml.cgi` port 80, `/xml.cgi` port 80 (text/plain), `/html/xml.cgi` port 8080, absolute-form `http://victim/xml.cgi` | PASS |
| Detection: speculative variants | same pcap | 1 alert each: `/HTML/XML.CGI`, `/html/xml.cgi?lang=en` (8080), `/html/xml%2Ecgi` | PASS |
| Detection: bypass-specific marker (I2 in research.md) | — | marker not obtained (see Limits) | UNTESTED |
| False positives | `230.danfoss_xml_api_benign.pcap` (lab, same server, HTTP 80/8080, `<cmd>` POST to `/html/other.cgi`, `xml.cgi.bak`, `notxml.cgi`), `http_1flow_p30`, `http_mal`, `12.uri_invalid` | 0 alerts on each | PASS |
| False positives: authenticated StoreView/BMS client | — | no trace; the design alerts on these clients | UNTESTED (alerts by design) |
| Regression | `regression.sh` before and after, then `comm` | 38 tests (2 new). New failures: none. Pre-existing failure: `19.SQLI` (rule 13), also in the baseline. Rule 230 fires on no existing pcap | PASS |
| `check/` registration | `add_check.sh --id 230 --pcap check/pcap/230.danfoss_xml_api.pcap`; benign expect generated by `mmt_sec_standalone` (0 lines) | `make _check.230.danfoss_xml_api => OK` (7 lines); `make _check.230.danfoss_xml_api_benign => OK` | PASS |

Step 6 iterations: 3/5, all passing. The second run used `--valgrind`. The third run, also with `--valgrind`, came after the absolute-form variant was added to the lab.

## Artifacts
- Rule: `rules/230.danfoss_xml_api.xml`
- Test: `check/pcap/230.danfoss_xml_api.pcap` + `check/expect/230.danfoss_xml_api.csv`; `check/pcap/230.danfoss_xml_api_benign.pcap` + `check/expect/230.danfoss_xml_api_benign.csv` (empty)
- Lab: `check/lab/230.danfoss_xml_api/` (mission.md, expect.json, docker-compose.yml, nginx.conf, client.py, payloads/, out/*.provenance.json, out/verify.json). If this is ever committed, leave out `out/*.pcap` (they are copies of the check/pcap files) and `out/*.log`.
- DPI request: none needed (SUPPORTED)
- Issue: not filed (`Issue: no`)
- PR: not opened (`PR: no`, unattended run). Nothing is committed: `git status --short` lists only the six untracked paths above.

## Sources
- CVE-2025-41450 via `fetch_intel.py` (cve.org): "Improper Authentication vulnerability in Danfoss AKSM8xxA Series … prior to version 4.2", CWE-305, CVSS 8.2. Ref: https://www.danfoss.com/en/service-and-support/coordinated-vulnerability-disclosure/danfoss-security-advisories/dsa-2025-03-01/. **This record does not describe the XML-interface bypass or AK-SM 800 / AK-SC 255/355.** The rule cites it only as "user-supplied; the record covers 8xxA only".
- Synacktiv 2023 advisory on AK-SM 800 / AK-SC 255/355 (no CVE). Its content was not recorded in this run (see Limits).
- Danfoss, "SC/SM XML Interface", AU342138209420en-000501: https://assets.danfoss.com/documents/latest/376199/AU342138209420en-000501.pdf (p.10 `POST http://10.38.25.31/xml.cgi HTTP/1.1`; p.18 "Requests are made via the POST command", `…/html/xml.cgi`; `<cmd action="command" …>`; credential placement p.10–14)
- Danfoss, "AK-SM8xxA 3.3 and higher – Use Header Authentication", AQ456722659855en-000201: https://assets.danfoss.com/documents/latest/353954/AQ456722659855en-000201.pdf
- Danfoss cybersecurity notice (EOL dates; "Do not connect a System Manager directly to public internet"): https://assets.danfoss.com/documents/latest/614557/BC577847894432en-000102.pdf
- Pcaps, all **lab capture** (cyberlab, `check/lab/230.danfoss_xml_api/`, images nginx:1.27-alpine@sha256:65645c7bb6a0, python:3.12-slim@sha256:5e2bdb1b0d54, cyberlab/tools:local@sha256:b7342aefa7b5):
  - attack.pcap → `check/pcap/230.danfoss_xml_api.pcap`: 84 frames, sha256 602189e9aa6b865b594f34d0c1a39f1e14c82e0fae6ed95c2bb364034c8950ea, cyberlab RESULT PASS
  - benign.pcap → `check/pcap/230.danfoss_xml_api_benign.pcap`: 68 frames, sha256 82fd05a7b7fbcdb709ac7e9d817fbf8b5389d400f34bc94e1c324a9fa67da42c, cyberlab RESULT PASS
  - repo benign pcaps: `check/pcap/http_1flow_p30.pcap`, `http_mal.pcap`, `12.uri_invalid.pcap`

## Limits and assumptions
- **The bypass marker was not obtained.**
  - The first Step 2 research subagent was stopped by API safeguards. Its error read: "Opus 4.8's safeguards flagged this message … can sometimes flag legitimate cybersecurity work" (request `req_011ChA5GQenMi5t9mVD8dyHJ`). The error pointed to the Cyber Verification Program (Defense Access) at https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude.
  - The second subagent (`a00e547f2b8364834`) reported that its response was stopped partway through writing, before it recorded the Synacktiv request detail. It gave no cause.
  - Following the advisor, this was not retried. Only the endpoint's identity was sourced, from Danfoss integration documentation. As a result, the rule does not distinguish the bypass from an authenticated client (questions.md Q1, Q3).
- **Known false positive:** legitimate StoreView, Enterprise and BMS clients send the same request shape and will alert. Deploy the rule where no such client should appear (internet edge, untrusted segments), or suppress known integrator IPs downstream. The rule has no built-in allow-list.
- **Assumed (questions.md Q4):** the rule matches POST only, as the Danfoss documentation describes. A GET to `xml.cgi` would be missed.
- The victim is an nginx stub that answers 200. No Danfoss firmware was available, so the server's real responses and any firmware-specific URI handling are untested. The three speculative variants (upper-case path, query string, `%2E`) are detection-side choices; whether real devices accept them is unverified.
- The rule cannot see TLS on 443/3443 unless the traffic is decrypted upstream. It cannot see the downstream defrost or setpoint write commands as separate events, nor the effect on the cabinets.
- `http.data` (the request body) was not extracted by MMT-DPI in this capture, where headers and body arrived in separate segments. The rule does not depend on it.
- Paths longer than 1023 bytes before `?` are ignored.
- The rule has no port condition. It was observed on ports 80 and 8080 only; other ports depend on MMT-DPI classifying the flow as HTTP.
- Unattended run: the design was not reviewed by a person (questions.md Q3–Q5 hold the applied recommendations). Without human review, the user's understanding of the rule is unconfirmed.

## Decision
Two choices for you:
- Accept rule 230 as an "XML-interface access" detector, which alerts on any POST to `xml.cgi`, including legitimate clients.
- Or supply the Synacktiv request detail, so a follow-up can add the bypass-specific condition.

No PR or issue was opened, so nothing else needs approval.

Work directory: `/Users/montimage/.cache/mmt-rule-generator/e2e-v160-danfoss-20261118/work` (brief.md, research.md, design.md, questions.md, test-iter*.log, regression-*.txt, add_check.log)

## Run cleanup
- cyberlab: `cyberlab status check/lab/230.danfoss_xml_api` → "no cyberlab lab resources"; no `nuke` was run.
- asm lease released: `asm deps release --session mmt-rule-generator-work` removed only artifact `cyberlab-dab2dda2f7c7-116285db` (the one this run acquired); errors: none.
- Dev container `e2e-danfoss-dev` (this run's) removed; image `mmt-rulegen-dev:local` untouched.
- Step 9 (PR): skipped — `PR: no`.
