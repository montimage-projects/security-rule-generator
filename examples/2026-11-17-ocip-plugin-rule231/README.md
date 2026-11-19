# 2026-11-17 — Rule 232 on an OCI-P MMT-DPI plugin (Cisco BroadWorks XXE, CVE-2026-20320)

> Renumbered 2026-11-19: this rule was id 231 when the experiment ran; it is now 232 because 231 is used by the OCPP 1.6-J charging-limit rule (Montimage/mmt-security PR #25). Logs and directory names keep the original id.

**Result: COMPLETE** (all 8 attack variants alert, including V7, the `<!DOCTYPE` split across TCP segments that the payload-scan rule missed; 0 on 5 benign; crafted pcaps only)

Follow-up of [2026-11-17-broadworks-oci-xxe](../2026-11-17-broadworks-oci-xxe/) (PARTIAL: payload scan, no OCI-P
dissector). Its DPI request was answered with a plugin, `ocip`, built with plugin_generator's dev branch
(`mmt-plugin`, skill `mmt-plugin-generator`), and rule 232 was rewritten on the plugin's attributes.

| Field | Value |
|---|---|
| Rule id | 232 (same id as the payload-scan rule; the old rule is kept as `rules/232.broadworks_oci_xxe_payload.xml` for comparison) |
| Rule type | ATTACK, single packet |
| Detection | `(#is_exist(OCIP.has_dtd) && #is_exist(OCIP.is_request))` for OCI-P on TCP 2208; SOAP branch (payload scan) kept |
| Plugin | `mmtp_ocip.so`: protocol `OCIP`, id 960, parent TCP port 2208; attributes `has_dtd`, `dtd`, `command_type`, `session_id`, `is_request` |
| Plugin tests | 28/28 (`mmt-plugin test`, 8 session tests), `--sanitize` clean; capture evaluation PASS (synthetic) |
| MMT-DPI | 1.10.2 |
| Test result | `test_rule.sh` `RESULT PASS`, last run with `--valgrind` |
| Old vs new | V7 split: 0 → 1 alert; V1–V6: 1 → 1; benign: 0 → 0 |
| `check/` harness | `make _check.232.broadworks_oci_xxe => OK` (expect refreshed) |
| Regression | before and after: only pre-existing `19.SQLI` (rule 13); no new failures |
| Evidence pcap SHA-256 | `a4b1b05ee88ffb80d2e9bd07ec348fe813d6eb469a7f3487a3ced3ea8ecb8560` |

## Files

| Path | Contents |
|---|---|
| `rules/232.broadworks_oci_xxe.xml` | The new rule (needs the plugin) |
| `rules/232.broadworks_oci_xxe_payload.xml` | The previous payload-scan rule, for comparison |
| `check/pcap/`, `check/expect/` | Registered attack pcap (V2) and its refreshed expected alert |
| `plugin/` | Copy of the plugin project: `plugin.yaml`, `plugin.lock`, `src/ocip_impl.c`, `tests/`, `make_tests.py` |
| `lab/gen_pcaps.py`, `lab/pcaps/` | Crafted V1–V7 and 3 benign pcaps (unchanged from the previous bundle) |
| `lab/gen_extra_pcaps.py`, `lab/pcaps-extra/` | Extra crafted variants: UTF-16 split, 3-way split, DTD in 2nd message, lower-case keyword, reordered segments |
| `lab/run_test.sh` | The `test_rule.sh` command with the 8 attack + 5 benign pcaps |
| `eval/` | Plugin capture evaluation (`pcap_eval.py`) and the per-frame tshark cross-check |
| `logs/` | test_rule logs (old, new, valgrind, extra), probe/dpi_lookup, add_check, regression, V7 alerts |
| `regression-baseline.txt` | Pre-plugin baseline (previous bundle's sandbox) |
| `regression-before.txt`, `regression-after.txt` | With the plugin: old rule / new rule |
| `report.md`, `brief.md` | Full checks, comparison, provenance, limits; the brief |

## Use it

1. Build and install the plugin (worktree `plugin_generator-ocip`, branch `feat/ocip-plugin`, not pushed):
   `mmt-plugin -C ocip-plugin/project install --sdk <mmt prefix> --prefix <prefix>`, then put `mmtp_ocip.so` in the
   MMT-DPI plugin directory (or `MMT_DPI_PLUGINS_DIR` holding it and the stock `libmmt_*.so`).
2. In mmt-security: `make gen_dpi`, rebuild the tools (remove `src/*.o src/lib/*.o`, `make`), recompile `rules/*.so`.
3. Copy `rules/232.broadworks_oci_xxe.xml` and `check/` as for any bundle.

The protocol is `OCIP` in rules (mmt-plugin registers the label upper-cased; mmt-security names are case-sensitive).
See `report.md`, "Limits and findings".
