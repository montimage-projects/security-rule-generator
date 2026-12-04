# Suricata 7 rule syntax and patterns

Read this in Step 5 (write the rule) and Step 6 (diagnose a failing test). Suricata 7 syntax; Snort-only keywords (`http_header:field`, `service:`, inline `content:"x",nocase`) are out of scope. Source of truth: `$S/suricata.sh keywords <regex>` (the pinned image) and the Suricata 7 rules documentation (https://docs.suricata.io/en/suricata-7.0.0/rules/).

Contents: [File layout](#file-layout) · [Rule anatomy](#rule-anatomy) · [Sticky buffers](#sticky-buffers) · [Options](#detection-options) · [Flowbits helpers](#flowbits-helper-rules) · [Lint](#lint-what-test_rulesh-runs) · [Patterns](#patterns-copy-the-closest-one) · [Troubleshooting](#troubleshooting)

## File layout

File name: `rules/<sid>.<short_name>.rules` (`short_name` snake_case, e.g. `1000001.ftp_bruteforce.rules`). One rule per line, no `\` continuation. A `#` comment on top names the source (CVE/ATT&CK/URL) and the lab (`labs/<sid>.<short_name>/`).

The file holds **exactly one alerting rule** with the brief's sid. Other lines are allowed only as `noalert` helpers (below). `test_rule.sh` checks that shape (`rule` line).

## Rule anatomy

```
alert tcp any 21 -> any any (msg:"LOCAL FTP brute force - 5 failed logins (530) to one client within 60 s";
    flow:to_client,established; content:"530 "; depth:4;
    detection_filter:track by_dst, count 5, seconds 60;
    classtype:attempted-user; reference:url,attack.mitre.org/techniques/T1110/001/;
    reference:url,capec.mitre.org/data/definitions/49.html; sid:1000001; rev:1;)
```

(Shown wrapped; write it on one line.)

| Part | Values | Notes |
|---|---|---|
| action | `alert` | `drop`/`reject`/`pass` only for an inline deployment; tests use `alert` |
| protocol | `tcp udp icmp ip`, or an app-layer protocol (`http ftp dns smtp tls ssh smb ...`) | an app-layer header (`alert http`) applies the rule to that protocol on any port |
| addresses/ports | `any`, CIDR, `[a,b]`, `!x`, `$HOME_NET`, `$EXTERNAL_NET`, `$HTTP_PORTS` | variables come from `suricata.yaml`; `suricata.sh` sets `HOME_NET`/`EXTERNAL_NET` to `any`, `--var` overrides |
| direction | `->` or `<>` | prefer `->` with `flow:` |
| `msg` | text | printed in every alert; say what was detected |
| `sid` | local sid ≥ 1000000, from `suricata.sh next-sid` | sids < 1000000 belong to published rulesets (NOTE) |
| `rev` | integer, start at 1 | bump on every change after merge |
| `classtype` | `attempted-recon`, `attempted-user`, `attempted-admin`, `web-application-attack`, `trojan-activity`, `misc-attack`, ... | from the stock `classification.config` |
| `reference` | `cve,2021-44228`, `url,<host/path>` | one per source |
| `metadata` | `key value` pairs | free-form |

## Sticky buffers

Suricata 7 uses **sticky buffers** with dotted names: name the buffer, then every following `content`/`pcre` applies to it until the next buffer. List them with `$S/suricata.sh keywords '^http\.'` (or `dns\.`, `tls\.` ...). The legacy content modifiers (`http_uri`, `http_header` after a `content`) still load but are deprecated: do not write them.

| Buffer | Holds | Needs |
|---|---|---|
| `http.uri`, `http.uri.raw` | normalized / raw request URI | `http` parser |
| `http.method`, `http.user_agent`, `http.host`, `http.cookie`, `http.header`, `http.request_body`, `http.stat_code`, `http.response_body` | request/response fields | `http` parser |
| `file.data` | HTTP/SMTP file or body data, decoded | the protocol parser |
| `dns.query` | the query name (dotted text) | `dns` parser |
| `tls.sni`, `tls.cert_subject`, `ja3.hash` | TLS handshake metadata; payload stays encrypted | `tls` parser |
| (none) | the stream/packet payload (default) | none |

There is no FTP reply buffer in 7.0.17: match FTP replies with `content` on the `to_client` stream. Prefer a sticky buffer over raw content: it survives segmentation, encoding and pipelining. Check the parser saw the traffic with `suricata.sh probe <trace> <proto>` (`references/feasibility.md`).

## Detection options

- `flow:to_server,established` / `to_client` — direction and state; nearly every TCP rule needs it.
- `content:"abc"; nocase; depth:N; offset:N; distance:N; within:N; fast_pattern;` — modifiers are separate options after the content; hex as `content:"|0d 0a|"`; negate with `content:!"x"`; `startswith`/`endswith` anchor to the buffer.
- `pcre:"/regex/flags"` — always pair with a `content` so a fast pattern exists.
- `bsize`, `isdataat`, `byte_test`, `byte_jump`, `byte_extract`, `byte_math` — length and binary fields.
- `flags:S`, `dsize`, `itype`, `icode`, `ttl`, `ip_proto` — header fields.
- `detection_filter:track by_src|by_dst|by_rule|by_both, count N, seconds T` — alert on every match after the first N in T seconds by that side: the brute-force/scan threshold. `threshold:type limit|threshold|both, ...` limits alert volume instead.
- `app-layer-protocol:http` — require the parser's protocol on a `tcp` header.

## Flowbits helper rules

A rule that needs an earlier event in the same flow uses a setter + checker pair in **one file**:

```
alert tcp any any -> any 21 (msg:"helper FTP USER seen"; flow:to_server,established; content:"USER "; depth:5; flowbits:set,ftp_user; flowbits:noalert; sid:1000002; rev:1;)
alert tcp any 21 -> any any (msg:"FTP 530 after USER"; flow:to_client,established; flowbits:isset,ftp_user; content:"530 "; depth:4; sid:1000001; rev:1;)
```

The setter carries `flowbits:noalert` (or `noalert;`) and its own local sid; only the checker (the brief's sid) alerts. A flowbit checked but never set (or set but never checked) is a lint FAIL.

## Host tagging with xbits

To flag what a detected host does next (the frames after a MitM starts, an infected device's later traffic), the detecting rule tags the host and a tag rule with its own sid alerts on the host's later packets. Flowbits cannot do it: they live in one flow. `xbits` with `track ip_src` or `track ip_dst` live in the **host table**, across flows. Tested in `examples/2026-12-04-host-tagging/` (sids 1095001–1095003, Suricata 7.0.17):

```
alert tcp any any -> any [23,2323] (msg:"... scan SYN, source host tagged"; ...; xbits:set,mirai_infected,track ip_src,expire 300; sid:1095001; rev:1;)
alert ip any any -> any any (msg:"HOST-TAG traffic from a host tagged as Mirai-infected (sid 1095001)"; ttl:>0; xbits:isset,mirai_infected,track ip_src; sid:1095002; rev:1;)
alert ip any any -> any any (msg:"HOST-TAG traffic to a host tagged as Mirai-infected (sid 1095001)"; ttl:>0; xbits:isset,mirai_infected,track ip_dst; sid:1095003; rev:1;)
```

- **Expiry.** `expire <s>` on the set; every further set refreshes it, and offline it runs on pcap time (with `expire 3` no tag alert came later than 3 s after the last detection). Always give `expire`: without it the tag did not expire within the trace (measured with an `expire 3` tag rule helper beside a detecting rule without `expire`).
- **Bounded state.** Tags are host-table entries: `host.hash-size`, `host.prealloc` and `host.memcap` in `suricata.yaml` bound them (4096, 1000 and 32mb in the pinned image's stock file) (an `ip_pair` track uses the `ippair` table instead).
- **One alert per packet.** `ttl:>0` matches every IPv4 packet and makes the tag rule a packet rule. Without it Suricata 7.0.17 runs the xbits-only rule once per flow and direction: 30 alerts against 138 on the same trace.
- **Counts.** The tag rule can also fire on the detecting packet, and a tagged packet can miss its alert; the counts vary between runs of the same trace (measured), which is consistent with the replay's worker threads (10 here) sharing the host table — a single-threaded run was not tried. Count incidents by the detecting sid.
- **Testing.** `test_rule.sh` takes one alerting rule per file, so each tag rule's file carries a `noalert;` copy of the detecting rule (its own local sid) that sets the same xbit; the detecting rule is tested alone. Then replay the three files together to show one detection followed by tagged traffic under distinct sids.
- **Lint.** An `xbits:isset` whose name no rule sets passes `suricata.sh lint` (only flowbits are checked): a misspelt name shows only as 0 alerts on the attack trace.
- **MAC.** xbits track IP addresses only: a host seen only in ARP (no IP) cannot be tagged (`references/feasibility.md` → *Known limits*).

## Lint (what `test_rule.sh` runs)

`suricata.sh lint` runs `suricata -T -v -S <file> --init-errors-fatal` in the pinned image, with the variables of `suricata.sh`:

- FAIL when Suricata exits ≠ 0 or prints an `Error` line (unknown keyword, bad argument, duplicate sid, undefined variable).
- FAIL when `N rules successfully loaded, M rules failed` has M > 0, or N ≠ the rules in the file.
- FAIL on `flowbit '<x>' is checked but not set` (or set but not checked).
- Warnings are printed (up to 8 lines) but do not fail the lint.

## Patterns (copy the closest one)

| Attack shape | Pattern |
|---|---|
| One packet carries a signature (URI, header, payload bytes) | app-layer header + sticky buffer + `content` (+ `pcre`), e.g. `alert http any any -> any any (msg:"..."; flow:to_server,established; http.uri; content:"${jndi:"; nocase; sid:...; rev:1;)` |
| Field out of spec | `bsize`/`byte_test`/`dsize` with `flow` |
| Request then malicious/abnormal reply | flowbits setter on the request (`noalert`) + checker on the reply |
| Flag a detected host's later traffic (host tagging) | `xbits:set,<name>,track ip_src,expire <s>` on the detecting rule + a tag rule `ttl:>0; xbits:isset,<name>,track ip_src` (or `ip_dst`) with its own sid (*Host tagging with xbits*) |
| Repetition / brute force (N failures in T) | match the failure reply + `detection_filter:track by_dst, count N, seconds T` (track the client side of a server reply) |
| Scan / flood (N packets in T) | `flags:S` / `itype` + `detection_filter:track by_src, ...` |
| Encoded variants | one `content` per encoding, or `pcre` with `/i`; test each variant trace |

## Troubleshooting

| Symptom (output of `scripts/test_rule.sh`) | Cause | Fix |
|---|---|---|
| `FAIL lint ... exit 1` + `Error: detect-parse: unknown rule keyword 'X'` | Snort-only keyword or typo | `suricata.sh keywords X`; Suricata name (`http.uri` sticky buffer, `content:"x"; nocase;`) |
| `Error: ... Duplicate signature` | two rules share a sid | one sid per rule |
| `FAIL lint ... flowbits` | checker without setter (or reverse), or key typo | add the `noalert` setter in the same file; same key spelling |
| `FAIL lint ... rule(s) loaded, n in the files` | a line did not load | one rule per line; read the printed `Error` lines |
| `FAIL rule ... other alerting rule(s)` | a second rule without `noalert` | make it a helper or move it to its own rule file and sid |
| `FAIL runtime ... error while reading` / `no packets read` | corrupt, truncated or empty trace | rerun the cyberlab mission; never edit a trace |
| `FAIL attack ... 0 alert(s)` | wrong direction/port, `flow` side, `depth` too small, threshold above the attack count, parser did not see the protocol, a `$VAR` not covering the lab addresses | check `alerts by gid:sid` lines, `suricata.sh probe` and `INFO vars`; compare with `out/verify.json` counts |
| `FAIL benign ... false-positive` | condition too loose (matches normal protocol use) | anchor (`depth`), add the discriminating field, use a flowbits context, or raise the threshold |
| `FAIL provenance` | trace not from cyberlab, changed after capture, or failed cyberlab's verify (`cyberlab verify ...`) | use `labs/<sid>.<short_name>/out/*.pcap` as written by cyberlab; on a verify failure fix the lab and re-run the mission |
