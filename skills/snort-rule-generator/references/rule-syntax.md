# Snort 3 rule syntax and patterns

Read this in Step 5 (write the rule) and Step 6 (diagnose a failing test). Snort 3 syntax only; Snort 2 rules (`uricontent`, `http_uri` as a content modifier, `threshold:`) are out of scope. A rule ported from Snort 2 or Suricata needs its content modifiers rewritten first: see [Content parameters](#content-parameters). Source of truth: `$S/snort.sh module <option>` (the help of the pinned image) and the Snort 3 rule writing guide (https://docs.snort.org/rules/).

Contents: [File layout](#file-layout) · [Rule anatomy](#rule-anatomy) · [Buffers](#buffers-and-service) · [Options](#detection-options) · [Content parameters](#content-parameters) · [Flowbits helpers](#flowbits-helper-rules) · [Lint](#lint-what-test_rulesh-runs) · [Patterns](#patterns-copy-the-closest-one) · [Troubleshooting](#troubleshooting)

## File layout

File name: `rules/<sid>.<short_name>.rules` (`short_name` snake_case, e.g. `1000001.ftp_bruteforce.rules`). One rule per line, no `\` continuation. A `#` comment on top names the source (CVE/ATT&CK/URL) and the lab (`labs/<sid>.<short_name>/`).

The file holds **exactly one alerting rule** with the brief's sid. Other lines are allowed only as flowbits helpers (below). `test_rule.sh` checks that shape (`rule` line).

## Rule anatomy

```
alert tcp any 21 -> any any ( msg:"LOCAL FTP brute force - repeated 530 login failures";
    flow:to_client,established; content:"530 ",depth 4;
    detection_filter:track by_dst, count 5, seconds 60;
    classtype:attempted-user; reference:url,attack.mitre.org/techniques/T1110/001/;
    reference:url,capec.mitre.org/data/definitions/49.html;
    metadata:policy security-ips; sid:1000001; rev:1; )
```

(Shown wrapped; write it on one line.)

| Part | Values | Notes |
|---|---|---|
| action | `alert` | `drop`/`reject` only if the user deploys inline; tests use `alert` |
| protocol | `tcp udp icmp ip`, or a service (`http ftp dns smtp ssl ...`) | a service header (`alert http`) applies the rule to that service on any port |
| addresses/ports | `any`, CIDR, `[a,b]`, `!x`, `$HOME_NET`, `$EXTERNAL_NET`, `$HTTP_PORTS` | variables come from the stock `snort.lua`; an undefined one is a lint error |
| direction | `->` or `<>` | prefer `->` with `flow:` |
| `msg` | text | printed in every alert; say what was detected |
| `sid` | local sid ≥ 1000000, from `snort.sh next-sid` | sids < 1000000 are reserved for Snort/Talos rules (NOTE) |
| `rev` | integer, start at 1 | bump on every change after merge |
| `classtype` | `attempted-recon`, `attempted-user`, `attempted-admin`, `web-application-attack`, `trojan-activity`, `misc-attack`, ... | from the stock `classifications` |
| `reference` | `cve,2021-44228`, `url,<host/path>` | one per source |
| `metadata` | `policy security-ips`, `service http` | `service` sets the service for port-independent matching |

## Buffers and service

Snort 3 uses **sticky buffers**: name the buffer, then every following `content`/`pcre` applies to it until the next buffer. List them with `$S/snort.sh buffers <pattern>` (e.g. `buffers http_`).

| Buffer | Holds | Needs |
|---|---|---|
| `http_uri`, `http_raw_uri` | normalized / raw request URI | `http_inspect` |
| `http_header`, `http_raw_header` | header block (`http_header:field user-agent;` narrows to one) | `http_inspect` |
| `http_method`, `http_stat_code`, `http_client_body` | method, status, body | `http_inspect` |
| `file_data` | HTTP/SMTP/POP/IMAP file or body data, decoded | the service inspector |
| `ssl_state`, `ssl_version` (options) | TLS handshake state | `ssl`; payload stays encrypted |
| `pkt_data` | the packet payload after the headers (default) | none |
| `raw_data` | payload before normalization | none |

`buffers` lists inspector buffers only; check generic cursors (`pkt_data`, `raw_data`) and options with `snort.sh module <name>`. The pinned 3.7.3.0 has no DNS query buffer (`snort.sh buffers dns` prints nothing): match DNS names in `pkt_data` as length-prefixed labels (`content:"|07|example|03|com|00|"`).

Prefer a parsed buffer over `pkt_data`: it survives segmentation, encoding and pipelining. Check the inspector saw the traffic with `snort.sh probe <trace> <inspector>` (`references/feasibility.md`).

## Detection options

- `flow:to_server,established` / `to_client` — direction and state; nearly every TCP rule needs it.
- `content:"abc"` — bytes to find in the current buffer; hex as `content:"|0d 0a|"`; negate with `content:!"x"`. Its modifiers (`nocase`, `depth N`, `offset N`, `distance N`, `within N`, `fast_pattern`) are comma-separated parameters inside the same option, `content:"abc",nocase,depth 4;`, never options of their own: see [Content parameters](#content-parameters).
- `pcre:"/regex/flags"` — always pair with a `content` so a fast pattern exists; flags `i s m U` (`U`/`R`/`B` as in Snort 3 help).
- `bufferlen`, `isdataat`, `byte_test`, `byte_jump`, `byte_extract` — length and binary fields.
- `flags:S`, `dsize`, `itype`, `icode`, `ttl`, `ip_proto` — header fields.
- `detection_filter:track by_src|by_dst, count N, seconds T` — alert only after N matches in T seconds by that side; this is the brute-force/scan threshold (Snort 3 has no `threshold:` rule option).
- `service:http` — bind to a service regardless of port.

Read any option's exact syntax with `$S/snort.sh module <option>` (e.g. `module detection_filter`, `module content`).

## Content parameters

In Snort 3 a `content` modifier is a **parameter of that `content` option**. It comes after the pattern, behind a comma; its value follows the name after a space:

```
content:"<pattern>",<parameter>[ <value>][,<parameter>[ <value>]]...;
```

| Parameter | Meaning (`snort.sh module content`) |
|---|---|
| `depth N` | search only the first N bytes of the buffer |
| `offset N` | start the search N bytes into the buffer |
| `distance N` | start the search N bytes after the cursor (the end of the previous match); N may be negative |
| `within N` | search at most N bytes from the cursor |
| `fast_pattern` | use this content for the fast pattern matcher instead of the one Snort picks; `fast_pattern_offset N` and `fast_pattern_length N` narrow it |
| `nocase` | match upper and lower case |

`N` is a number or a `byte_extract` variable. Example: `content:"USER ",nocase,offset 0,depth 5; content:"root",distance 0,within 16,fast_pattern;`

These parameters are **never rule options of their own**. Snort 2 and Suricata write each modifier as a separate option after the content (`content:"abc"; depth:4;`). The pinned Snort 3 rejects every one of them (`ERROR: ... unknown rule keyword: depth.`), and `scripts/test_rule.sh` stops on them before it starts a container (`FAIL prelint`, below). When you port a Snort 2 or Suricata rule, move each modifier into the `content` it follows:

| Classic (Snort 2 / Suricata) | Snort 3 |
|---|---|
| `content:"abc"; depth:4;` | `content:"abc",depth 4;` |
| `content:"abc"; offset:2;` | `content:"abc",offset 2;` |
| `content:"abc"; distance:1;` | `content:"abc",distance 1;` |
| `content:"abc"; within:8;` | `content:"abc",within 8;` |
| `content:"abc"; fast_pattern;` (or `fast_pattern:only;`) | `content:"abc",fast_pattern;` |
| `content:"abc"; nocase;` | `content:"abc",nocase;` |
| `content:"abc"; nocase; offset:2; depth:10;` | `content:"abc",nocase,offset 2,depth 10;` |

Inside the parameter list the value separator is a space: `content:"abc",depth:4;` is a syntax error.

## Flowbits helper rules

A rule that needs an earlier event in the same flow uses a setter + checker pair in **one file**:

```
alert tcp any any -> any 21 (msg:"helper FTP USER seen"; flow:to_server,established; content:"USER ",depth 5; flowbits:set,ftp_user; flowbits:noalert; sid:1000002; rev:1;)
alert tcp any 21 -> any any (msg:"FTP 530 after USER"; flow:to_client,established; flowbits:isset,ftp_user; content:"530 ",depth 4; sid:1000001; rev:1;)
```

The setter carries `flowbits:noalert` and its own local sid; only the checker (the brief's sid) alerts. A key that is checked but never set (or set but never checked) is a lint FAIL.

## Lint (what `test_rule.sh` runs)

First, on the host and before any container starts, `test_rule.sh` reads the rule text (`prelint` line). A `nocase`, `depth`, `offset`, `distance`, `within` or `fast_pattern` written as a separate option is a `FAIL prelint` line that names the option and its [content parameter](#content-parameters), then `RESULT FAIL` (exit 2) with no `INFO image` line. Quoted strings and comments are not read, and `flowbits:` and every other Snort 3 option pass.

Then `snort.sh lint` runs `snort -c /etc/snort/snort.lua -R <file> -T --warn-rules --warn-vars --warn-flowbits` in the pinned image:

- FAIL when Snort exits ≠ 0 (unknown keyword, bad option argument, undefined variable).
- FAIL on a `duplicates previous rule` or `flowbits key` warning.
- FAIL when the loaded text-rule count ≠ the stock baseline (empty rule file, measured per image) + the rules in the file — a rule Snort silently dropped.
- `--pedantic` is **not** used (it turns every warning fatal). `--warn-all` is not used either: it adds stock-config warnings that say nothing about the rule.
- A `has no fast pattern` warning is a `NOTE lint-perf` line: the rule loads and runs but is evaluated on every packet of its port group. Accept it for header-only rules (scans, SYN floods) and list it under Limits; otherwise add a `content`.

## Patterns (copy the closest one)

| Attack shape | Pattern |
|---|---|
| One packet carries a signature (URI, header, payload bytes) | service header + sticky buffer + `content` (+ `pcre`), e.g. `alert http any any -> any any (msg:"..."; flow:to_server,established; http_uri; content:"${jndi:",nocase; sid:...; rev:1;)` |
| Field out of spec | `byte_test`/`bufferlen`/`dsize` with `flow` |
| Request then malicious/abnormal reply | flowbits setter on the request (`noalert`) + checker on the reply |
| Repetition / brute force (N failures in T) | match the failure reply + `detection_filter:track by_dst, count N, seconds T` (track the client side of a server reply) |
| Scan / flood (N packets in T) | `flags:S` / `itype` + `detection_filter:track by_src, ...` (NOTE lint-perf expected) |
| Encoded variants | one `content` per encoding, or `pcre` with `/i`; test each variant trace |

## Troubleshooting

| Symptom (output of `scripts/test_rule.sh`) | Cause | Fix |
|---|---|---|
| `FAIL prelint ... 'depth:4' is a separate rule option` (no `INFO image` line) | a content modifier in the Snort 2 / Suricata form | move it into the `content` it follows, `content:"...",depth 4;` ([Content parameters](#content-parameters)) |
| `FAIL lint ... exit 1` + `ERROR: ... unknown rule keyword: X` | Snort 2 keyword or typo | `snort.sh module X`; Snort 3 name (`http_uri;` sticky, `detection_filter` not `threshold`) |
| `ERROR: ... Undefined variable` | `$VAR` not in stock `snort.lua` | use `any` or a stock variable |
| `FAIL lint ... flowbits` | checker without setter (or reverse), or key typo | add the `noalert` setter in the same file; same key spelling |
| `FAIL lint ... duplicate sid` / `text rules N != baseline + n` | two rules share a sid, or a line did not load | one sid per rule; one rule per line |
| `FAIL rule ... other alerting rule(s)` | a second rule without `flowbits:noalert` | make it a helper or move it to its own rule file and sid |
| `FAIL runtime ... DAQ read error` / `no packets analyzed` | corrupt, truncated or empty trace | rerun the cyberlab mission; never edit a trace |
| `FAIL attack ... 0 alert(s)` | wrong direction/port, `flow` side, `depth` too small, threshold above the attack count, inspector did not parse the protocol (port) | check `alerts by gid:sid` lines and `snort.sh probe`; compare with `out/verify.json` counts |
| `FAIL benign ... false-positive` | condition too loose (matches normal protocol use) | anchor (`depth`), add the discriminating field, use a flowbits context, or raise the threshold |
| `FAIL provenance` | trace not from cyberlab, changed after capture, or failed cyberlab's verify (`cyberlab verify ...`) | use `labs/<sid>.<short_name>/out/*.pcap` as written by cyberlab; on a verify failure fix the lab and re-run the mission |
| `NOTE lint-perf ... no fast pattern` | no `content` | add one, or accept for header-only rules (Limits) |
