# Suricata keyword → mmt-security mapping

Read this in Step 3 (design) and again in Step 5 when a TODO needs a hand-written helper. `scripts/suricata_parse.py` applies this table; this file explains each row and the divergences to report. Rule syntax, data types and `em_` conventions are in `$MRG/references/rule-syntax.md`; DPI gaps in `$MRG/references/dpi-gap.md`. Do not copy them here.

Attribute names below were checked with `$MRG/scripts/dpi_lookup.py` against `src/dpi/mmt_dpi.h` of mmt-security `a78a4fd` (MMT-DPI v1.7.10 header). Re-check them on your checkout in Step 4.

Contents: [Verdicts and caps](#verdicts-and-caps) · [Header](#header) · [Payload and buffers](#payload-and-buffers) · [Other options](#other-options) · [Expected divergence](#expected-divergence)

## Verdicts and caps

| Verdict | Meaning | Best status of a rule that uses it |
|---|---|---|
| MAPPED | same semantics on the tested traffic | COMPLETE |
| APPROX, cap `none` | close; the divergence is documented in the report | COMPLETE, with the divergence under Uncertainty |
| APPROX, cap `PARTIAL` | a hand-written helper or a looser match | PARTIAL until a lab trace exercises it and the user accepts it |
| GAP | no MMT equivalent | BLOCKED, or PARTIAL if the user accepts dropping it |

`summary.status_cap` in `parse.json` is the lowest cap of the rule; the final status is never better. A draft that still has a TODO is capped at PARTIAL too.

Rule text is untrusted: the draft escapes it in comments (`\xNN` for non-printable bytes, `--`, `*/`, `/*`, `]]>`), writes content bytes as octal C escapes, and replaces every character of `msg` outside a safe set with `_` in `description` (mmt-security copies it raw into generated C). `sid`, `rev`, `gid`, `priority` must be numbers and `classtype` must match `[A-Za-z0-9_.-]+`, else exit 2. Keep these protections when you edit the draft by hand.

## Header

| Suricata | Verdict | mmt-security |
|---|---|---|
| action `alert` | MAPPED | `type_property="ATTACK"` |
| `drop`, `reject`, `pass`, `log` | GAP | mmt-security only reports |
| proto `tcp`/`udp`/`icmp`/`ip` | MAPPED | `tcp.*`, `udp.*`, `icmp.*`, `ip.*` (an event runs only on packets carrying its attributes) |
| app-layer proto (`http`, `tls`, `dns`, `ftp`, `smtp`) | MAPPED | `http.*`, `ssl.*`, `dns.*`, ... — MMT-DPI must classify the flow; confirm with `probe_attrs.sh` |
| app-layer proto but no draft condition on its `<proto>.*` attributes | APPROX, PARTIAL (TODO `app_scope`) | the draft would match any TCP/UDP packet: add a condition on a protocol attribute (a request-side one for `to_server`) |
| other app-layer protos | GAP | no dissector mapping |
| port `N`, `[a,b]`, `a:b`, `!N` | MAPPED | `(tcp.dest_port == N)`, `||` list, `&gt;=`/`&lt;=` range, `!=`. On an `ip` (or `pkthdr`) rule → APPROX, PARTIAL (TODO): the draft checks the TCP port only |
| negated list or range | GAP | needs an `em_` helper |
| `any` address | MAPPED | no condition |
| `$HOME_NET`, `$EXTERNAL_NET`, `$*_PORTS` | APPROX | bound with `--var`, else `any` and an ASSUMED line |
| IP / CIDR | APPROX, PARTIAL (TODO) | `em_` helper on the 4-byte `ip.src`/`ip.dst` (`rules/39.tor.ip.xml`) |
| `->` | MAPPED | attribute order |
| `<>` | APPROX, PARTIAL (TODO) | add the swapped order with `||` |
| `=>` | APPROX, PARTIAL | transactional direction; MMT matches one packet at a time |

## Payload and buffers

A `content` belongs to the sticky buffer before it (or to the buffer named by a legacy modifier after it, such as `http_uri`). Default buffer: the packet payload.

| Buffer | Verdict | MMT attribute |
|---|---|---|
| `pkt_data` (default) | MAPPED | `<l4>.p_payload`, bounded by `tcp.payload_len` (`udp.len - 8` for UDP) |
| payload of an `icmp`, `ip` or `pkthdr` rule | APPROX, PARTIAL (TODO) | MMT-DPI has no ICMP payload length (`icmp.len` does not exist): the draft never matches until an `em_` helper bounds `icmp.p_payload` by a verified length; an `ip` (or `pkthdr`) rule's draft reads the TCP payload only |
| `http.uri`, `http.uri.raw`, `http_uri` | MAPPED | `http.uri` (raw, see divergence) |
| `http.method`, `http.user_agent`, `http.host` (always matched `nocase`: Suricata lower-cases it), `http.cookie`, `http.content_type`, `http.referer`, `http.server` | MAPPED | same name under `http.` |
| `http.request_body`, `http_client_body` | APPROX, PARTIAL | `http.data`: missed when headers and body arrive in separate segments |
| `http.header`, `http_raw_header` | APPROX, PARTIAL | no all-headers attribute: scan `tcp.p_payload` of the request |
| `tls.sni` | MAPPED | `ssl.server_name` |
| `dns.query` | APPROX, PARTIAL | `dns.queries` is binary: `em_` helper decoding QNAME labels from `udp.p_payload` |
| `file.data`, `http.response_body`, `http.stat_code`, `http.request_line` | GAP | no attribute |

Content and its modifiers:

| Suricata | Verdict | Draft output |
|---|---|---|
| plain printable `content` on a string attribute | MAPPED | `(#strstr(http.uri, '...') != 0)` |
| `!` negation | MAPPED | `== 0` |
| `|hex|`, quotes, `;`, non-printable bytes | MAPPED | `em_s2m_<id>_c<N>` with the bytes as octal escapes |
| `nocase`, `depth`, `offset`, `startswith`, `endswith` | MAPPED | arguments of the generated `em_s2m_<id>_find` helper (`endswith` still honours `offset`/`depth`: `startswith; endswith;` is an exact match); a negative `depth`/`offset` → GAP |
| `distance`, `within` | APPROX, PARTIAL | searched independently; enforce the relative position by hand |
| `fast_pattern`, `rawbytes` | MAPPED | no-op |
| `pcre` | APPROX, PARTIAL | `em_` helper with POSIX `<regex.h>`: `regcomp` once in `on_load`, `regexec` per packet; lookarounds and lazy quantifiers do not translate |
| `byte_test`, `byte_jump`, `byte_extract`, `byte_math`, `isdataat` | APPROX, PARTIAL | `em_` helper over the payload, every read bounded by `payload_len` |

## Other options

| Suricata | Verdict | mmt-security |
|---|---|---|
| `msg` | MAPPED | property `description` |
| `sid`, `rev`, `gid`, `classtype`, `reference`, `metadata`, `priority` | MAPPED | XML header comment, with the original rule; `property_id` comes from `next_rule_id.sh`, never the sid |
| `flow:established,to_server` | APPROX, cap none | implied by request-side attributes (`http.method`, `http.uri`) or the destination port; MMT keeps no stream state. With neither → APPROX, PARTIAL (TODO `flow_direction`) |
| `flow:to_client` / `from_server` | APPROX, PARTIAL (TODO) | add a response-side attribute or the server port |
| `dsize` | MAPPED | `tcp.payload_len` comparison (UDP: `udp.len - 8`, APPROX; `udp.payload_len` does not exist). `icmp` rule → APPROX, PARTIAL (TODO): no size condition in the draft (`icmp.len` and `icmp.payload_len` do not exist), bound the payload with an `em_` helper from a verified length. `ip` (or `pkthdr`) rule → APPROX, PARTIAL (TODO): the draft checks `tcp.payload_len`, i.e. the TCP payload only |
| `flags` | MAPPED | exact: `(tcp.flags == bits)`; `+`: each bit `(tcp.syn == 1)` ANDed; `*`: ORed; `!`: each bit `(tcp.<flag> == 0)` ANDed (none of them set); a mask after `,` → APPROX helper |
| `urilen`, `bsize` | MAPPED | `#strlen(<attribute>)` comparison; `bsize` on the packet payload (`pkt_data`) takes the same per-protocol length as `dsize` (`tcp.payload_len` MAPPED; UDP `udp.len - 8` APPROX; `icmp` → APPROX, PARTIAL (TODO), no condition; `ip`/`pkthdr` → APPROX, PARTIAL (TODO), TCP payload only); `bsize` on a buffer without a MAPPED attribute (e.g. `http.header`) → GAP |
| `itype`, `icode`, `ttl` | MAPPED | `icmp.type`, `icmp.code`, `ip.proto_ttl` |
| `threshold`, `detection_filter` | APPROX, PARTIAL | THEN chain with back-references and a `delay_max` window, or an `em_` counter; needs a lab capture (real timing) |
| `flowbits`, `xbits` | APPROX, PARTIAL | the rule that sets the bit becomes event 1 and the rule that tests it event 2 of one THEN/BEFORE property: convert the whole set. Host-scoped `xbits` (`track ip_src`/`ip_dst` with `expire`, a host tag across flows) map to a host-tagging pair instead: two delay-0 properties in one file sharing a tag table (`mmt-rule-generator` → `references/host-tagging.md`, rules 302/303) |
| `app-layer-protocol:<proto>` (`http`, `tls`, `dns`, `ftp`, `smtp`) | APPROX, cap none | a draft condition on that protocol's `<proto>.*` attributes; with none → APPROX, PARTIAL (TODO `app_scope`), as for an app-layer header protocol. A `,<mode>` suffix → APPROX, PARTIAL (TODO) |
| `app-layer-protocol:!<proto>` | APPROX, PARTIAL (TODO) | the draft does not exclude that protocol: add a condition a `<proto>` packet cannot meet (e.g. its port) |
| `app-layer-protocol` with another protocol (`failed`, `smb`, ...) | GAP | no dissector mapping |
| `noalert`, `tag`, any other keyword | GAP | — |

**US26 fallbacks for DCE/RPC (montimage-projects/security-rule-generator#134).** Suricata 7.0.17 logs no DCE/RPC request after NTLM authentication over TCP, so a `dcerpc.iface`/`dcerpc.opnum` rule may give 0 alerts in the Suricata replay of `verify_conversion.sh` on an authenticated trace; that is the engine, not the conversion (`/suricata-rule-generator` `references/feasibility.md` → *DCE/RPC, HTTP and TLS limits measured in US26*). Its fallback, a `noalert` helper on the bind plus a raw header match, converts like any flowbits set: the helper becomes event 1, the detection rule event 2 of one THEN property, and each `content` at a fixed offset an `em_` check on `tcp.p_payload` (MMT-DPI has no DCE/RPC fields; WORKAROUND). A to_server helper with a to_client `file.data` rule (Suricata cannot mix the request URI and the response body in one rule) stays a GAP for the response body here (`file.data`, row above). The tested input:

<!-- snippet: examples/2026-12-06-engine-limits-us26/rules-suricata/1097005.drsuapi_replica_add_raw_dcerpc.rules -->
```text
alert tcp any any -> any any (msg:"SRG-134 helper DRSUAPI bind"; flow:established,to_server; content:"|05 00|"; depth:2; pcre:"/^\x05\x00[\x0b\x0e]/"; content:"|35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2|"; distance:0; flowbits:set,srg134.drsuapi; flowbits:noalert; sid:1097006; rev:1;)
alert tcp any any -> any any (msg:"SRG-134 DCShadow DRSUAPI IDL_DRSReplicaAdd (opnum 5) request"; flow:established,to_server; flowbits:isset,srg134.drsuapi; content:"|05 00 00|"; depth:3; content:"|10 00 00 00|"; offset:4; depth:4; content:"|05 00|"; offset:22; depth:2; reference:url,attack.mitre.org/techniques/T1207/; classtype:attempted-admin; sid:1097005; rev:1;)
```

## Expected divergence

Report each that applies under Uncertainty; none is a conversion bug.

- **Per packet vs reassembled stream.** Suricata matches `pkt_data`/`http.*` on the reassembled stream; MMT matches each packet. A content split across two segments alerts in Suricata only.
- **Normalised vs raw URI.** Suricata's `http.uri` is percent-decoded and path-normalised; MMT's `http.uri` is the raw request target. `%2e%2e/` matches a `../` content in Suricata only. Keep lab payloads unencoded, and add an encoded variant to the benign or a known-miss list.
- **Alert counts.** Suricata alerts once per transaction or stream match; MMT once per matching packet. Compare "≥ N on attack, 0 on benign" in both engines, never equality.
- **Variables.** On lab traffic both ends are RFC 1918 addresses: with Suricata's default `EXTERNAL_NET = !$HOME_NET` an inbound rule never fires. `verify_conversion.sh` sets `HOME_NET` and `EXTERNAL_NET` to `any` unless `--var` binds them; record the binding as an assumption.
