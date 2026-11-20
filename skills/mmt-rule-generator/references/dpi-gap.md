# DPI feasibility and gap requests

Read this in Step 4. A rule can only use what MMT-DPI extracts. Feasibility has two levels, and both are checked:

1. **Declared** — the protocol and attribute exist in the DPI header: `scripts/dpi_lookup.py check proto.att ...` prints `OK` (exit 0).
2. **Extracted** — the dissector actually fills the attribute for this traffic: `scripts/probe_attrs.sh <evidence.pcap> proto.att ...` prints a count > 0 with a plausible sample value. Run it whenever an evidence pcap exists; without one, level 2 is UNTESTED.

Useful lookups: `dpi_lookup.py proto <name>` lists every attribute of a protocol; `dpi_lookup.py search <keyword>` finds candidate names. Generic attributes (`p_payload`, `payload_len`, `packet_count`, `data_count`, `first_packet_time`) exist for almost every protocol — a protocol with **only** generic attributes is classified but not dissected (example: `ssh`).

## Known MMT-DPI limitations (v1.10.1, verified with lab captures)

| Protocol | Limitation | Evidence | Consequence |
|---|---|---|---|
| `http2` | only the **first frame of each TCP segment** is extracted (`http2.type`, `header_stream_id`); a segment carrying HEADERS+RST_STREAM reports type 1 only; the connection preface is reported as type 32 | real nginx h2c capture: tshark 100 RST_STREAM, MMT 0 | HTTP/2 Rapid Reset (CVE-2023-44487) is a GAP for field-based rules; workaround = `em_` frame walker over `http2.p_payload` bounded by its length |
| `ssh` | classified only (generic attributes) | `dpi_lookup.py proto ssh` | version/algorithm rules are GAP |
| TLS-wrapped anything | payload encrypted | — | use cleartext labs; rules on TLS need TLS attributes |

Crafted pcaps that put one message per segment hide the `http2` limitation — confirm framing-dependent attributes on a real capture.

## Verdict

| Verdict | Condition | Next |
|---|---|---|
| SUPPORTED | every required attribute declared and (when a pcap exists) extracted | Step 5 |
| WORKAROUND | a required field is missing, but the indicator can be computed from available data — e.g. a byte pattern in `tcp.p_payload` bounded by `tcp.payload_len`, a port + payload-length heuristic | ask the user: accept the workaround (state its false-positive/negative cost) or treat as GAP |
| GAP | protocol unknown, or a required field neither declared nor computable | write the DPI request below; stop the rule unless the user accepts a partial rule |

Prefer a DPI attribute over a payload workaround: payload scanning misses segmented/encrypted data and is slower. Never silently replace a missing field with a weaker heuristic.

## DPI request — write `docs/dpi-requests/<id>.<short_name>.md`

Run `mkdir -p docs/dpi-requests`, take `<id>` from `scripts/next_rule_id.sh`, and fill `assets/dpi-request-template.md`, keeping its headings verbatim. The maintainer must be able to implement it without asking a question, so every section is required:

- The exact protocol (RFC/spec section with URL), transport and default ports.
- Each missing attribute: proposed name in MMT-DPI style (`snake_case`, scoped by protocol), MMT data type (`MMT_U8_DATA`, `MMT_U16_DATA`, `MMT_U32_DATA`, `MMT_STRING_DATA`, `MMT_HEADER_LINE`, `MMT_DATA_IP_ADDR`, ...), byte offset/length or parsing rule, which message types carry it, and example values.
- The evidence pcap with packet numbers where each field appears. If none exists, get one through cyberlab (`lab-traffic.md`; a crafted trace is enough for a field-level request) with its lab directory `check/lab/<id>.<short_name>/`; `ls` that path before citing it — never cite a `/tmp` file; `tshark -r x.pcap -V -Y '<filter>' -c 3` output is the clearest proof of the expected values.
- The draft rule that will use the attributes, so the maintainer sees the real need. Build it from a pattern in `rule-syntax.md`: only `value` THEN/BEFORE/AND/OR/NOT/COMPUTE, only the operators listed there (no regex `=~`). Grammar check, mechanical: copy the draft to a temp file, replace each requested attribute with a declared one of the same kind (string → `http.uri`, number → `tcp.src_port`), and run `scripts/test_rule.sh --rule <temp> --id <id>`; the `compile` and `lint` lines must PASS. Paste the draft with the real attribute names.
- Acceptance check: "with the new DPI, `scripts/probe_attrs.sh <pcap> <attrs>` reports count > 0 and the listed values".

The local MMT-DPI source (`../mmt-dpi`, if present) documents how protocols are added in `docs/Add-New-Protocol.md`; cite it when the request is for a whole new protocol.

## Filing the issue

Only when `grep -qx 'Issue: yes' "$WORK/brief.md"` succeeds (the user answered yes in Step 1; never in an unattended run). `Issue: yes` authorizes reaching this point, not the act itself: show the user the request file path, the target repo and the issue title, and get their explicit confirmation immediately before running `gh issue create`. No confirmation → keep the Markdown file and report the issue as NOT FILED.

```bash
gh issue create --repo montimage-projects/mmt-dpi \
  --title "Add <proto>.<att>[, ...] extraction for mmt-security rule <id> (<attack name>)" \
  --body-file docs/dpi-requests/<id>.<short_name>.md --label enhancement
```

If the label does not exist, retry without `--label`. If `gh` is not authenticated or the repo is not reachable, keep the Markdown file and report the issue as NOT FILED with the error. Record the issue URL in the final report.
