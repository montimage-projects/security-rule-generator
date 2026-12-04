# Suricata feasibility

Read this in Step 4. A rule can only match what Suricata sees: a sticky buffer an app-layer parser fills, or the raw stream/packet bytes. Feasibility has two levels, and both are checked:

1. **Declared** — the pinned image knows every keyword and sticky buffer of the design: `$S/suricata.sh keywords '<regex>'` lists it (from `suricata --list-keywords`). **A keyword or buffer missing from that list is a GAP** (Suricata 7.0.17 has, for example, `http.uri`, `http.user_agent`, `dns.query`, `tls.sni`, `ftpdata_command`, but no FTP reply buffer). An unknown keyword also fails lint.
2. **Seen** — the app-layer parser actually processed this traffic: `$S/suricata.sh probe <lab>/out/attack.pcap <app proto>` prints `PROBE <proto> flows=<n> tx=<n>` from the final `stats` event of `eve.json`, plus `PROBE decoder pkts=...`. `NOTE <proto> 0` means the parser never saw the traffic (wrong port detection, encrypted, malformed). Run it on the cyberlab attack trace; without a trace, level 2 is UNTESTED.

App-layer protocol names are those of `suricata.yaml` `app-layer.protocols` (`http`, `ftp`, `smtp`, `tls`, `ssh`, `dns`, `smb`, `dcerpc`, `modbus`, `dnp3`, `enip`, `sip`, `rdp`, `mqtt`, `http2`, ...).

## Verdict

| Verdict | Condition | Next |
|---|---|---|
| SUPPORTED | every keyword/buffer declared, and the protocol's parser shows the traffic in `probe` (flows/tx > 0). This includes `content` on the **cleartext stream** of a protocol the parser sees, even when Suricata has no sticky buffer for that field (e.g. FTP replies: no reply buffer, but `probe attack.pcap ftp` printed `PROBE ftp flows=8 tx=24`, so `content:"530 "; depth:4;` on `flow:to_client` is SUPPORTED) | Step 5 |
| WORKAROUND | a sticky buffer for the field exists but the rule cannot use it (the parser does not run on this port or flow), or no parser sees the traffic (`NOTE <proto> 0`) and the indicator is in raw bytes: `content` with `depth`/`offset`, `byte_test`, `pcre`, or a header-only rule | ask the user: accept it (state its false-positive/negative cost: misses segmented, compressed or re-encoded data) or treat it as GAP; unattended → accept (logged in `questions.md`). Caps the status at PARTIAL |
| GAP | a needed keyword/buffer is not in `keywords`, or the indicator is not on the wire in a form Suricata can read: payload inside TLS, a protocol neither parsed nor visible in raw bytes, a host-only indicator | stop the rule and go to Step 8 as BLOCKED, unless the user accepts a partial rule |

Prefer a sticky buffer to raw bytes: it is normalized (URI decoding, header parsing, dechunking, decompression for `file.data`) and survives segmentation. When a buffer for the field exists, never silently replace it with a raw-byte match: that is a WORKAROUND and must be stated.

## Known limits of the pinned image (Suricata 7.0.17, stock `suricata.yaml`)

| Case | What Suricata sees | Consequence |
|---|---|---|
| TLS/HTTPS, SMTPS, FTPS | handshake metadata only (`tls.sni`, `tls.cert_subject`, `ja3.hash`, ...) | payload rules are GAP; ask cyberlab for the cleartext variant (HTTP on 80, FTP on 21) |
| A protocol on a non-standard port | the probing parser detects most protocols on any port (`probe` shows the flows) | check `probe`; otherwise use an `app-layer-protocol` keyword or a port in the header |
| `HOME_NET`/`EXTERNAL_NET` | lab traffic is RFC 1918 on both sides | `suricata.sh` sets both to `any`; bind real values with `--var` and record them |
| Rate over many flows | `detection_filter`/`threshold` count per tracked address (`by_src`, `by_dst`, `by_rule`, `by_both`) | thresholds are per side unless `by_rule` |
| Offline replay | `-r pcap -k none`: checksums ignored, every packet replayed once | timing comes from the pcap: window rules need a `lab capture` |
| Tagging a host after a detection (flag its later packets until an expiry) | `xbits` with `track ip_src`/`ip_dst` keep a bit per IP address in the host table, with `expire`; no keyword tracks a MAC | Host tagging by IP is SUPPORTED (`references/rule-syntax.md` → *Host tagging with xbits*). A host seen only by its MAC, such as an ARP-only device (Kitsune's Mirai capture labels ARP broadcasts with no IP), **cannot be tagged**: GAP for that part; suggest `/mmt-rule-generator`, whose `references/host-tagging.md` tags by MAC |
| A baseline learned from the trace (IP–MAC bindings, first contacts, per-host rates) | `dataset`/`datarep` test or add values in a set (optionally loaded from a file), `iprep` reads a pre-loaded list, `threshold`/`detection_filter` use fixed counts; `lua` scripts can keep state | Suricata **cannot learn a baseline from the trace itself** with signature keywords: none has a learning window that builds state from the first packets and then switches to detection, so a set filled by the same traffic flags every first occurrence from the trace start. A learn-then-detect design is a GAP for this skill (it neither writes nor tests Lua); a pre-loaded `dataset` or `iprep` list is an approximation only when the hosts are known in advance. Suggest `/mmt-rule-generator`, whose `references/learn-then-detect.md` has tested patterns |

## Reporting a gap

Write the gap in the report (Step 8): the indicator, why Suricata cannot see it (`keywords` output, `probe` output, TLS), and what would make it detectable (cleartext variant, a newer Suricata with the buffer, another sensor). Keep the `keywords` and `probe` lines as evidence in `$WORK`.
