# Rule 230 — Danfoss StoreView XML auth bypass (2026 European cold-chain attacks): COMPLETE

Detects `POST /xml.cgi` requests that select the hidden code-of-the-day authentication path with `eds_only` or `quantum_only`; 1 alert on each of 3 attack variants and 0 alerts on 2 benign pcaps.

## How the attack works and how the rule detects it

Internet-exposed Danfoss AK-SM/AK-SC StoreView controllers expose an XML API at `/xml.cgi`. The `getauth` action normally checks the configured user password, but the undocumented `eds_only` / `quantum_only` attributes divert it to `check_code_of_day`, which accepts a five-digit code derived only from the device date. An attacker sends a `POST /xml.cgi` body such as `<cmd user="" password="87796" action="getauth" eds_only="1"></cmd>`; success returns full admin (`authtype=16777215`), after which cooling and defrost parameters can be changed. The rule matches the request method, URI, and payload tokens `getauth` plus `eds_only` or `quantum_only`; no window or back-reference is needed because the bypass is a single request. Alert event 2 adds the IP pair to the output.

## How the attack works and how the rule detects it (added on 2026-11-27, after the run)

_Added for [#62](https://github.com/montimage-projects/security-rule-generator/issues/62), after the run: written from the rule files and this report, with sources limited to those already recorded in the repository. Each rule file gained a matching `Attack:` / `Signal:` / `Sources:` header comment; no rule logic changed._

### Rule 230 — Danfoss StoreView XML authentication bypass (CVE-2025-41450, code of the day)

**Attack.** Danfoss AK-SM/AK-SC StoreView refrigeration controllers expose an XML API at `/xml.cgi`, and `getauth` is the command that logs a client in. When the request carries the undocumented `eds_only` or `quantum_only` attribute, the controller skips the configured password and checks a five-digit "code of the day" computed only from the device date. An attacker who sends, for example, `<cmd user="" password="87796" action="getauth" eds_only="1"></cmd>` gets full admin rights (`authtype=16777215`) and can then change cooling and defrost settings, as in the 2026 attacks on European supermarket controllers (the link between those attacks and this exact bypass is not confirmed).

**Signal.** One cleartext HTTP request, client to server: a `POST` to `/xml.cgi` whose payload holds the token `getauth` together with `eds_only` or `quantum_only`. No count or time window is needed because the bypass is a single request. It is distinctive because the normal StoreView web login sends `getauth` with the user's password and never these hidden service-mode attributes.

**Rule logic.** A `THEN` property with delay 0: event 1 requires `http.method == 'POST'`, `http.uri == '/xml.cgi'` (exact string equality) and `em_danfoss_getauth_bypass(http.p_payload, http.payload_count) == 1`, a bounded, case-sensitive byte search for `getauth` and then for `eds_only` or `quantum_only` anywhere in the same payload; event 2 (`ip.src != ip.dst`) only adds the IP pair to the alert. Method, URI and body tokens must all be seen on the same packet. The report says the rule "matches the request method, URI"; the rule's URI test is exact, so it matches only the path `/xml.cgi`, not `/html/xml.cgi` or a URI with a query string.

**Look-alikes.** A normal `getauth` login without the hidden attribute gave 0 alerts, and ordinary HTTP traffic gave 0. A legitimate vendor service login that really uses `eds_only` or `quantum_only` alerts by design, since that path is high-risk and worth review. Logins with weak or default passwords, which public reports name as an initial access route in the 2026 attacks, look like normal logins and are not detected.

**Evasions.** HTTPS on 443/3443 hides the request unless TLS is decrypted upstream. A body split across TCP segments could escape the per-packet scan (the published request fits one segment; not tested). Not tested: the `/html/xml.cgi` path that Danfoss documents for the XML interface, a query string or percent-encoding in the URI, or a different letter case, would all fail the exact URI comparison or the case-sensitive token search.

**Sources.**
- Attack: https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers — the discoverers' write-up of the xml.cgi code-of-the-day bypass reached through getauth and a service-mode attribute.
- Attack: https://ironhackers.es/en/danfoss-ak-sm-800a-cve-2025-41450/ — reproduction with the exact `getauth` / `eds_only="1"` request and the admin response.
- Detection: none found — searched: the run's report.md, research.md, README.md and brief.md, and landing-page/data/attack-references.json.

**References.** Added on 2026-11-27 for #51, after the run: ids taken only from this bundle's files and `landing-page/data/attack-references.json`, without a web search.
- ATT&CK: none found — searched: this bundle's report.md, research.md and rule files, landing-page/data/attack-references.json
- CVE: CVE-2025-41450 https://www.cve.org/CVERecord?id=CVE-2025-41450 — Danfoss AK-SM 8xxA authentication bypass (xml.cgi, date-derived password)


## Checks

| Check | Command / evidence | Observed | Status |
|---|---|---|---|
| DPI declared | `dpi_lookup.py check http.method http.uri http.p_payload http.payload_count http.content_type` | 5/5 found | PASS |
| DPI extracted | `probe_attrs.sh $WORK/lab/attack_eds.pcap http.method http.uri http.p_payload http.payload_count` | method 1, uri 1, p_payload 2, payload_count 2 | PASS |
| Compile (-Werror) + lint | `test_rule.sh --rule rules/230.danfoss_storeview_auth_bypass.xml --id 230 ...` | `PASS compile`, `PASS lint` | PASS |
| Runtime | same `test_rule.sh` invocation | exit 0 on all 5 pcaps | PASS |
| Detection | `$WORK/lab/attack_eds.pcap` (crafted from published PoC) | 1 alert | PASS |
| Detection variant | `$WORK/lab/attack_quantum.pcap` (`quantum_only`) | 1 alert | PASS |
| Detection variant | `$WORK/lab/attack_reordered.pcap` (single quotes, reordered attributes) | 1 alert | PASS |
| False positives | `$WORK/lab/benign_login.pcap` (normal `getauth`, no hidden flag) | 0 alerts | PASS |
| False positives | `check/pcap/http_1flow_p30.pcap` (normal HTTP) | 0 alerts | PASS |
| Valgrind | last `test_rule.sh` iteration with `--valgrind` | `RESULT PASS` | PASS |
| Regression | `regression.sh --out $WORK/regression-after.txt` vs baseline | 1 failing of 37; only pre-existing `19.SQLI` (rule 13); no new failures | PASS |
| `check/` registration | `add_check.sh --id 230 --pcap ... --name 230.danfoss_storeview_auth_bypass` | 1 line added; `make _check.230... => OK` | PASS |

## Artifacts

- Rule: `rules/230.danfoss_storeview_auth_bypass.xml`
- Test: `check/pcap/230.danfoss_storeview_auth_bypass.pcap`, `check/expect/230.danfoss_storeview_auth_bypass.csv`
- Lab generator: `$WORK/lab/gen_pcaps.py` (synthetic, not committed)
- DPI request: none; all attributes SUPPORTED
- PR: not opened — `PR: no` in the brief

## Sources

- CERT-FR alert `CERTFR-2026-ALE-012`: https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-012/
- CVE-2025-41450: https://www.cve.org/CVERecord?id=CVE-2025-41450
- Claroty Team82, "Freeze the Controller, Defrost the Food": https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers
- Synacktiv advisory (AK-SM 800 / AK-SC 255 / AK-SC 355): https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf
- Ironhackers, CVE-2025-41450 reproduction: https://ironhackers.es/en/danfoss-ak-sm-800a-cve-2025-41450/
- Midnight Blue, Danfoss SM-800A research: https://www.midnightblue.nl/blog/multiple-rce-danfoss-aksm800a
- Reuters, 2 Nov 2026: https://www.reuters.com/business/retail-consumer/temperature-soars-swedish-grocery-store-freezers-one-store-blames-hackers-2026-11-02/
- The Guardian, 2 Nov 2026: https://www.theguardian.com/world/2026/nov/02/supermarket-freezers-across-europe-hit-by-second-suspected-cyber-attack
- Pcap provenance: crafted from the published PoC request; SHA-256 `f9db7a0e9ffa386b0c541a0b2f11f550607f7e87a362dafac7ec041bd11db330`.

## Limits and assumptions

- **Assumption:** the 2026 campaign's exact initial vector is not officially confirmed. ANSSI described direct internet exposure and weak passwords; CVE-2025-41450 is a documented public bypass. This rule detects the documented hidden service-path attempt, not generic weak/default-password logins or Copeland/Dixell XWEB exploitation.
- **HTTPS:** StoreView also uses TLS on 443/3443. The rule only sees cleartext HTTP; HTTPS needs a terminating or decrypting vantage point. This is a visibility limit, not a tested payload variant.
- **Segmentation:** the matcher scans the HTTP payload as dissected by MMT-DPI. The published request is small and fits one TCP segment; a body split across segments could evade this version.
- **Intentional alert:** a legitimate vendor service login using `eds_only` / `quantum_only` will alert. That path is high-risk and worth review.
- **Synthetic evidence:** no public or repo pcap for this incident was available; the attack pcaps are crafted from the published request. No production/victim traffic or third-party data is included.
- **Tooling:** `xmllint` is not installed in this environment; XML well-formedness was checked with Python `ElementTree` and the `test_rule.sh` lint, both passed.
- **Pre-existing repo state:** `src/dpi/mmt_dpi.h` was already modified and `skills/` was already untracked before this run; neither was changed or staged by this run. The new files are the rule, `check/pcap/230...`, and `check/expect/230...`.

## Decision

No approval needed. The rule and check files are local; the PR and MMT-DPI issue were not authorized. If you want coverage for weak-password/default-credential logins or the Copeland/Dixell XWEB family, that should be a separate follow-up rule.

Run summary: 4/5 test iterations, last with valgrind. Work directory: `/home/montimage/.cache/mmt-rule-generator/20261116-153031`.
