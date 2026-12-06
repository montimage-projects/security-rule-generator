# Snort 3 keyword → mmt-security mapping

Read this in Step 3 (design) and again in Step 5 when a TODO needs a hand-written helper. `scripts/snort_parse.py` applies this table; this file explains each row and the divergences to report. Rule syntax, data types and `em_` conventions are in `$MRG/references/rule-syntax.md`; DPI gaps in `$MRG/references/dpi-gap.md`. Do not copy them here.

Attribute names below were checked with `$MRG/scripts/dpi_lookup.py` against `src/dpi/mmt_dpi.h` of mmt-security `a78a4fd` (MMT-DPI v1.7.10 header). Re-check them on your checkout in Step 4.

Contents: [Verdicts and caps](#verdicts-and-caps) · [Snort 2 input](#snort-2-input) · [Header](#header) · [Payload and buffers](#payload-and-buffers) · [Other options](#other-options) · [Expected divergence](#expected-divergence)

## Verdicts and caps

| Verdict | Meaning | Best status of a rule that uses it |
|---|---|---|
| MAPPED | same semantics on the tested traffic | COMPLETE |
| APPROX, cap `none` | close; the divergence is documented in the report | COMPLETE, with the divergence under Uncertainty |
| APPROX, cap `PARTIAL` | a hand-written helper or a looser match | PARTIAL until a lab trace exercises it and the user accepts it |
| GAP | no MMT equivalent | BLOCKED, or PARTIAL if the user accepts dropping it |

`summary.status_cap` in `parse.json` is the lowest cap of the rule; the final status is never better. A draft that still has a TODO is capped at PARTIAL too.

Rule text is untrusted: the draft escapes it in comments (`\xNN` for non-printable bytes, `--`, `*/`, `/*`, `]]>`), writes content bytes as octal C escapes, and replaces every character of `msg` outside a safe set with `_` in `description` (mmt-security copies it raw into generated C). `sid`, `rev`, `gid`, `priority` must be numbers and `classtype` must match `[A-Za-z0-9_.-]+`, else exit 2. Keep these protections when you edit the draft by hand.

## Snort 2 input

The parser reads Snort 3 only. Snort 2 syntax exits 2 with a pointer to `scripts/to_snort3.sh` (snort2lua in the pinned Snort image):

- `uricontent`, or `nocase`/`depth`/`offset`/`distance`/`within`/`rawbytes`/`fast_pattern` as separate options (Snort 3 puts them inside `content:"x",nocase,depth 4`);
- a buffer keyword right after the last content (`content:"/x.php"; http_uri;`): in Snort 2 it modifies that content, in Snort 3 it would apply to nothing.

`content:"a"; http_uri; content:"b";` is valid in both versions but means different things (Snort 3: `a` on pkt_data, `b` on the URI). `snort-lint` loads it under both readings, so it cannot tell, and a mission written from the same reading would pass in both engines. The parser applies the Snort 3 reading, adds a `snort_version` row (APPROX, PARTIAL) and a TODO, unless `--snort3` says the source is known to be Snort 3. If the rule came from a Snort 2 ruleset, convert it with `to_snort3.sh` instead. `urilen` is Snort 2 only (Snort 3: `http_uri; bufferlen`).

## Header

| Snort 3 | Verdict | mmt-security |
|---|---|---|
| action `alert` | MAPPED | `type_property="ATTACK"` |
| `block`, `drop`, `reject`, `rewrite`, `pass`, `log`, `react` | GAP | mmt-security only reports |
| service rule `alert http ( ... )`, or `alert ( ... service:http; )` | MAPPED | any address and port; `http.*` attributes |
| proto `tcp`/`udp`/`icmp`/`ip` | MAPPED | `tcp.*`, `udp.*`, `icmp.*`, `ip.*` (an event runs only on packets carrying its attributes) |
| proto `http`, `ssl`, `dns`, `ftp`, `smtp` | MAPPED | `http.*`, `ssl.*`, `dns.*`, ... — MMT-DPI must classify the flow; confirm with `probe_attrs.sh` |
| app protocol (header or `service:`) but no draft condition on its `<proto>.*` attributes | APPROX, PARTIAL (TODO `app_scope`) | the draft would match any TCP/UDP packet: add a condition on a protocol attribute (a request-side one for `flow:to_server`) |
| proto `file`, other services | GAP | no dissector mapping |
| port `N`, `[a,b]`, `a:b`, `!N` | MAPPED | `(tcp.dest_port == N)`, `||` list, `&gt;=`/`&lt;=` range, `!=`. On an `ip` (or `pkthdr`) rule → APPROX, PARTIAL (TODO): the draft checks the TCP port only |
| negated list or range | GAP | needs an `em_` helper |
| `any` address | MAPPED | no condition |
| `$HOME_NET`, `$EXTERNAL_NET`, `$*_PORTS` | APPROX | bound with `--var`, else `any` and an ASSUMED line; `verify_conversion.sh` replays Snort with the same values |
| IP / CIDR | APPROX, PARTIAL (TODO) | `em_` helper on the 4-byte `ip.src`/`ip.dst` (`rules/39.tor.ip.xml`) |
| `->` | MAPPED | attribute order |
| `<>` | APPROX, PARTIAL (TODO) | add the swapped order with `||` |

## Payload and buffers

A `content` belongs to the sticky buffer before it. Default buffer: `pkt_data`.

| Buffer | Verdict | MMT attribute |
|---|---|---|
| `pkt_data` (default), `raw_data` | MAPPED | `<l4>.p_payload`, bounded by `tcp.payload_len` (`udp.len - 8` for UDP) |
| payload of an `icmp` or `ip` rule | APPROX, PARTIAL (TODO) | MMT-DPI has no ICMP payload length (`icmp.len` does not exist): the draft never matches until an `em_` helper bounds `icmp.p_payload` by a verified length; an `ip` (or `pkthdr`) rule's draft reads the TCP payload only |
| `http_uri`, `http_raw_uri` | MAPPED | `http.uri` (raw, see divergence) |
| `http_uri:<part>` (path, query, ...) | APPROX, PARTIAL | whole `http.uri` |
| `http_method`, `http_cookie`, `http_raw_cookie` | MAPPED | `http.method`, `http.cookie` |
| `http_header:field user-agent` / `host` / `cookie` / `referer` / `content-type` / `server` | MAPPED | `http.user_agent`, `http.host`, `http.cookie`, `http.referer`, `http.content_type`, `http.server` |
| `http_header` (all headers), `http_raw_header`, other `field` | APPROX, PARTIAL | no all-headers attribute: scan `tcp.p_payload` of the request |
| `http_client_body` | APPROX, PARTIAL | `http.data`: missed when headers and body arrive in separate segments |
| `file_data`, `js_data`, `vba_data`, `http2_frame_data`, any unknown option without a value, `http_stat_code`, `http_stat_msg`, `http_version`, `http_param`, `http_true_ip`, `http_raw_body`, `http_trailer`, `dce_stub_data`, `sip_*`, `ber_data`, `ssl_state`, `ssl_version`, ... | GAP | no attribute |

Content and its modifiers (inside the content option):

| Snort 3 | Verdict | Draft output |
|---|---|---|
| plain printable `content` on a string attribute | MAPPED | `(#strstr(http.uri, '...') != 0)` |
| `!` negation | MAPPED | `== 0` |
| `|hex|`, quotes, `;`, non-printable bytes | MAPPED | `em_sn2m_<id>_c<N>` with the bytes as octal escapes |
| `nocase`, `depth N`, `offset N` | MAPPED | arguments of the generated `em_sn2m_<id>_find` helper |
| `distance N`, `within N` | APPROX, PARTIAL | searched independently; enforce the relative position by hand |
| `fast_pattern`, `fast_pattern_offset`, `fast_pattern_length` | MAPPED | no-op |
| `depth`/`offset` with a `byte_extract` variable or a negative value, other sub-options | GAP | — |
| `pcre`, `regex` | APPROX, PARTIAL | `em_` helper with POSIX `<regex.h>`: `regcomp` once in `on_load`, `regexec` per packet; lookarounds and lazy quantifiers do not translate |
| `byte_test`, `byte_jump`, `byte_extract`, `byte_math`, `isdataat` | APPROX, PARTIAL | `em_` helper over the payload, every read bounded by `payload_len` |

## Other options

| Snort 3 | Verdict | mmt-security |
|---|---|---|
| `msg` | MAPPED | property `description` |
| `sid`, `rev`, `gid`, `classtype`, `reference`, `metadata`, `priority`, `rem` | MAPPED | XML header comment, with the original rule; `property_id` comes from `next_rule_id.sh`, never the sid |
| `service:http` (or another mapped service) | APPROX, cap none | the service's MMT attributes; Snort matches only flows its wizard identifies as that service |
| `service:<other>` | APPROX, PARTIAL (TODO) | no restriction in the draft |
| `flow:established,to_server` | APPROX, cap none | implied by request-side attributes (`http.method`, `http.uri`) or the destination port; MMT keeps no stream state. With neither → APPROX, PARTIAL (TODO `flow_direction`) |
| `flow:to_client` / `from_server` | APPROX, PARTIAL (TODO) | add a response-side attribute or the server port |
| `dsize` | MAPPED | `tcp.payload_len` comparison (UDP: `udp.len - 8`, APPROX). `icmp` rule → APPROX, PARTIAL (TODO): no size condition in the draft (`icmp.len` does not exist), bound the payload with an `em_` helper from a verified length. `ip` (or `pkthdr`) rule → APPROX, PARTIAL (TODO): the draft checks `tcp.payload_len`, i.e. the TCP payload only |
| `flags` | MAPPED | exact: `(tcp.flags == bits)`; `+`: each bit `(tcp.syn == 1)` ANDed; `*`: ORed; `!`: each bit `(tcp.<flag> == 0)` ANDed; a mask after `,` → APPROX helper |
| `bufferlen` | MAPPED | `#strlen(<attribute>)` comparison; on pkt_data/raw_data the same per-protocol length as `dsize` (`tcp.payload_len` MAPPED; UDP `udp.len - 8` APPROX; `icmp` → APPROX, PARTIAL (TODO), no condition; `ip` → APPROX, PARTIAL (TODO), TCP payload only); on a buffer without a MAPPED attribute, or with `relative` → GAP |
| `itype`, `icode`, `ttl` | MAPPED | `icmp.type`, `icmp.code`, `ip.proto_ttl` |
| `detection_filter` | APPROX, PARTIAL | THEN chain with back-references and a `delay_max` window, or an `em_` counter; needs a lab capture (real timing) |
| `flowbits` | APPROX, PARTIAL | the rule that sets the bit becomes event 1 and the rule that tests it event 2 of one THEN/BEFORE property: convert the whole set |
| `tag`, `replace`, `react`, `rewrite`, `sd_pattern`, `icmp_id`, `dce_*`, any other keyword | GAP | — |

**US26 fallbacks for DCE/RPC (montimage-projects/security-rule-generator#134).** Snort 3.7.3.0's `dce_iface`/`dce_opnum` do not match authenticated DCE/RPC requests, so `/snort-rule-generator` writes the interface and opnum test as a `flowbits:noalert` helper on the bind plus a raw header match (its `references/feasibility.md` → *DCE/RPC and TLS limits measured in US26*). Such an input converts like any flowbits set: the helper becomes event 1, the detection rule event 2 of one THEN property, and each `content`/`byte_test` at a fixed offset an `em_` check on `tcp.p_payload` (MMT-DPI has no DCE/RPC fields: WORKAROUND). A rule with `dce_*` options stays a GAP; read the fallback form when its author wrote one. The tested input:

<!-- snippet: examples/2026-12-06-engine-limits-us26/rules-snort/1096015.drsuapi_replica_add_raw_dcerpc.rules -->
```text
alert tcp any any -> any any ( msg:"SRG-134 helper - DCE/RPC bind to DRSUAPI"; flow:to_server,established; content:"|05 00|",depth 2; byte_test:1,>=,11,2; byte_test:1,<=,14,2; content:"|35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2|",distance 0; flowbits:set,srg134.drsuapi_bound; flowbits:noalert; sid:1096016; rev:1; )
alert tcp any any -> any any ( msg:"SRG-134 DCShadow rogue DC - DRSUAPI IDL_DRSReplicaAdd (opnum 5) request"; flow:to_server,established; flowbits:isset,srg134.drsuapi_bound; content:"|05 00 00|",depth 3; byte_test:1,&,0x01,3; content:"|10 00 00 00|",offset 4,depth 4; content:"|05 00|",offset 22,depth 2; classtype:attempted-admin; reference:url,attack.mitre.org/techniques/T1207/; sid:1096015; rev:1; )
```

## Expected divergence

Report each that applies under Uncertainty; none is a conversion bug.

- **Per packet vs reassembled stream.** Snort matches `pkt_data` and the `http_*` buffers on reassembled, `http_inspect`-normalised data; MMT matches each packet. A content split across two segments alerts in Snort only.
- **Normalised vs raw URI.** Snort's `http_uri` is percent-decoded and path-normalised; MMT's `http.uri` is the raw request target. `%2e%2e/` matches a `../` content in Snort only. Keep lab payloads unencoded, and add an encoded variant to the benign or a known-miss list.
- **Alert counts.** Snort alerts once per matching PDU or stream inspection; MMT once per matching packet. `equiv` requires "≥ N on attack, MMT ≥ Snort, 0 on benign", never equality.
- **Variables.** Snort's default `snort.lua` sets `HOME_NET` and `EXTERNAL_NET` to `any`, but its `*_PORTS` lists are specific. `verify_conversion.sh` replays a copy of the rule with every header variable bound by `--var` or set to `any`, matching the parser; record the binding as an assumption.
