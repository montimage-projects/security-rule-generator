# Snort feasibility

Read this in Step 4. A rule can only match what Snort sees: a buffer an inspector fills, or raw packet bytes. Feasibility has two levels, and both are checked:

1. **Declared** — the pinned image knows the buffer and every option: `$S/snort.sh buffers <pattern>` lists the buffer; `$S/snort.sh module <option or inspector>` prints its help (an unknown name prints nothing useful and lint will fail on it).
2. **Seen** — the inspector actually processed this traffic: `$S/snort.sh probe <lab>/out/attack.pcap <inspector> [appid wizard binder]` prints a `PROBE <module> <peg>=<n> ...` line per module. A `NOTE <module> 0` line means the module never saw the traffic (no stats). Run it on the cyberlab attack trace; without a trace, level 2 is UNTESTED.

Useful probe modules: the service inspector (`http_inspect`, `ftp_server`, `dns`, `smtp`, `ssl`, `ssh`, `sip`, `modbus`, `dnp3` ...), `wizard` (service detection on non-standard ports: `tcp_hits`), `binder` (`service_changes`), `appid`, `stream_tcp` (reassembly: `rebuilt_packets`).

## Verdict

| Verdict | Condition | Next |
|---|---|---|
| SUPPORTED | every buffer/option declared, and an inspector shows the traffic in `probe` (peg counts > 0). This includes `pkt_data`/`content` on a **cleartext protocol** whose service inspector or `stream_tcp` shows the flow, even when Snort has no parsed buffer for that field (e.g. FTP replies: no ftp reply buffer, but `probe attack.pcap ftp_server stream_tcp` printed `ftp_server total_packets=40` and `stream_tcp rebuilt_packets=40`, so `content:"530 ",depth 4` on `flow:to_client` is SUPPORTED) | Step 5 |
| WORKAROUND | only when a parsed buffer for the field exists but the rule cannot use it (e.g. the inspector does not fire on this port or flow, so the rule falls back to raw bytes), or no inspector sees the traffic at all (`NOTE <module> 0` for the service inspector and `stream_tcp`) and the indicator is in raw packet bytes: `pkt_data`/`raw_data` `content` with `depth`/`offset`, `byte_test`, `pcre`, or a header-only rule | ask the user: accept it (state its false-positive/negative cost: misses segmented, compressed or re-encoded data) or treat it as GAP; unattended → accept (logged in `questions.md`). Caps the status at PARTIAL |
| GAP | the indicator is not on the wire in a form Snort can read: payload inside TLS, a protocol neither parsed nor visible in raw bytes, or a host-only indicator | stop the rule and go to Step 8 as BLOCKED, unless the user accepts a partial rule |

Prefer a parsed buffer to raw bytes: it is normalized (URI decoding, header folding, chunking, gzip for `file_data`) and survives segmentation. When a parsed buffer for the field exists, never silently replace it with a raw-byte match: that is a WORKAROUND and must be stated.

## Known limits of the pinned image (Snort 3.7.3.0, stock `snort.lua`)

| Case | What Snort sees | Consequence |
|---|---|---|
| TLS/HTTPS, SMTPS, FTPS | handshake metadata only (`ssl` inspector: version, state, SNI via `ssl` options) | payload rules are GAP; ask cyberlab for the cleartext variant (HTTP on 80, FTP on 21) |
| HTTP on a non-standard port | `wizard` detects it if the traffic looks like HTTP (`wizard tcp_hits > 0`) | check `probe ... wizard http_inspect`; otherwise use a `service` header |
| Many alerts on one packet | default event queue logs 3 events per packet | `snort.sh replay` raises it to 64 so co-loaded rules do not hide each other |
| Rate over many flows | `detection_filter` counts per tracked address, per Snort instance | thresholds are per source/destination, not global |
| Tagging a host after a detection (flag its later packets until an expiry) | `flowbits` live in one flow; the pinned image has no `xbits` or `hostbits` option (`snort.sh module xbits`: no match); `tag:host_src,seconds N` logs the host's later packets to a packet logger but raises no alert of its own sid (measured: a scan rule with `tag:host_src,seconds 300` on the #96 `mirai-tag` trace gives only its own 9 alerts in `alert_json`) | host tagging is **not expressible in a Snort rule**: no rule can test a bit another rule set on a host. A host-tagging design is a GAP here. Suggest `/mmt-rule-generator`, whose `references/host-tagging.md` has tested patterns (by MAC and by IP), or Suricata's `xbits` |
| A baseline learned from the trace (IP–MAC bindings, first contacts, per-host rates) | options compare against fixed values: `arp_spoof` checks a static IP–MAC list from `snort.lua` (`arp_spoof.hosts[]`), `reputation` a pre-loaded IP list, `rate_filter`/`detection_filter`/`event_filter` fixed counts | Snort **cannot learn a baseline from the trace itself**: no option builds state from the first packets and then switches to detection. A learn-then-detect design is a GAP here; the configured-list approximations need the bindings or hosts known in advance. Suggest `/mmt-rule-generator`, whose `references/learn-then-detect.md` has tested patterns |

## Reporting a gap

There is no upstream request file for Snort. Write the gap in the report (Step 8): the indicator, why Snort cannot see it (probe output, TLS, missing inspector), and what would make it detectable (cleartext variant, decryption point, another sensor). Keep the probe lines as evidence in `$WORK`.
