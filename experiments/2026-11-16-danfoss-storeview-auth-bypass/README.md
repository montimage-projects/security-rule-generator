# 2026-11-16 — Danfoss StoreView XML auth bypass

**Result: COMPLETE**

Rule `230.danfoss_storeview_auth_bypass.xml` detects `POST /xml.cgi` requests
that carry `getauth` plus the hidden `eds_only` or `quantum_only` service-path
attribute. This is the documented CVE-2025-41450 authentication bypass used to
gain full admin on Danfoss AK-SM/AK-SC StoreView controllers; it is the entry
primitive investigated for the October/November 2026 European cold-chain
attacks that forced supermarket refrigeration into defrost.

| Field | Value |
|---|---|
| Rule id | 230 |
| Rule type | ATTACK |
| Protocol | HTTP (cleartext; TLS needs decryption/termination) |
| Target | `POST /xml.cgi`, `getauth`, `eds_only` / `quantum_only` |
| MMT-DPI | v1.10.1 |
| Test result | `test_rule.sh` `RESULT PASS`, last run with `--valgrind` |
| Detection | 1 alert on each of 3 attack pcaps; 0 on 2 benign pcaps |
| `check/` harness | `make _check.230.danfoss_storeview_auth_bypass => OK` |
| Regression | Only pre-existing `19.SQLI` (rule 13); no new failures |
| Evidence pcap SHA-256 | `f9db7a0e9ffa386b0c541a0b2f11f550607f7e87a362dafac7ec041bd11db330` |

## Files

| Path | Contents |
|---|---|
| `rules/230.danfoss_storeview_auth_bypass.xml` | The rule |
| `check/pcap/230.danfoss_storeview_auth_bypass.pcap` | Registered attack pcap (`eds_only` variant) |
| `check/expect/230.danfoss_storeview_auth_bypass.csv` | Expected alert line for the harness |
| `lab/gen_pcaps.py` | Scapy generator for all synthetic pcaps |
| `lab/pcaps/attack_eds.pcap` | `eds_only="1"` attack (same bytes as the check pcap) |
| `lab/pcaps/attack_quantum.pcap` | `quantum_only="1"` variant |
| `lab/pcaps/attack_reordered.pcap` | Reordered attributes, single quotes |
| `lab/pcaps/benign_login.pcap` | Normal `getauth`, no hidden attribute |
| `report.md` | Full check table, sources, limits, decision |
| `research.md` | Incident/CVE research and indicator citations |
| `brief.md` | Intake and authorizations |
| `regression-baseline.txt`, `regression-after.txt` | Regression failure summaries |

## Provenance and limits

- The attack pcaps are **synthetic**, generated from the published PoC request;
  they are not production captures and contain no victim data.
- The 2026 campaign's exact initial vector is not officially confirmed. The rule
  targets the publicly documented CVE-2025-41450 bypass, not generic
  weak/default-password logins or Copeland/Dixell XWEB exploitation.
- The rule only sees cleartext HTTP. HTTPS StoreView deployments need a
  terminating or decrypting vantage point.
- A legitimate vendor service login using `eds_only` / `quantum_only` will alert;
  that path is high-risk and should be reviewed.

See `report.md` for the full evidence and decision.
