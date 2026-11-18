# Snort feasibility

Read this in Step 4. A rule can only match what Snort sees: a buffer an inspector fills, or raw packet bytes. Feasibility has two levels, and both are checked:

1. **Declared** — the pinned image knows the buffer and every option: `$S/snort.sh buffers <pattern>` lists the buffer; `$S/snort.sh module <option or inspector>` prints its help (an unknown name prints nothing useful and lint will fail on it).
2. **Seen** — the inspector actually processed this traffic: `$S/snort.sh probe <lab>/out/attack.pcap <inspector> [appid wizard binder]` prints a `PROBE <module> <peg>=<n> ...` line per module. A `NOTE <module> 0` line means the module never saw the traffic (no stats). Run it on the cyberlab attack trace; without a trace, level 2 is UNTESTED.

Useful probe modules: the service inspector (`http_inspect`, `ftp_server`, `dns`, `smtp`, `ssl`, `ssh`, `sip`, `modbus`, `dnp3` ...), `wizard` (service detection on non-standard ports: `tcp_hits`), `binder` (`service_changes`), `appid`, `stream_tcp` (reassembly: `rebuilt_packets`).

## Verdict

| Verdict | Condition | Next |
|---|---|---|
| SUPPORTED | every buffer/option declared, and the inspector shows the traffic in `probe` (peg counts > 0) | Step 5 |
| WORKAROUND | no inspector or sticky buffer for the field, but the indicator is in raw bytes: `pkt_data`/`raw_data` `content` with `depth`/`offset`, `byte_test`, `pcre`, or a header-only rule | ask the user: accept it (state its false-positive/negative cost: misses segmented, compressed or re-encoded data) or treat it as GAP. Caps the status at PARTIAL |
| GAP | the indicator is not on the wire in a form Snort can read: payload inside TLS, a protocol neither parsed nor visible in raw bytes, or a host-only indicator | stop the rule and go to Step 8 as BLOCKED, unless the user accepts a partial rule |

Prefer a parsed buffer to raw bytes: it is normalized (URI decoding, header folding, chunking, gzip for `file_data`) and survives segmentation. Never silently replace a missing buffer with a weaker raw-byte heuristic.

## Known limits of the pinned image (Snort 3.7.3.0, stock `snort.lua`)

| Case | What Snort sees | Consequence |
|---|---|---|
| TLS/HTTPS, SMTPS, FTPS | handshake metadata only (`ssl` inspector: version, state, SNI via `ssl` options) | payload rules are GAP; ask cyberlab for the cleartext variant (HTTP on 80, FTP on 21) |
| HTTP on a non-standard port | `wizard` detects it if the traffic looks like HTTP (`wizard tcp_hits > 0`) | check `probe ... wizard http_inspect`; otherwise use a `service` header |
| Many alerts on one packet | default event queue logs 3 events per packet | `snort.sh replay` raises it to 64 so co-loaded rules do not hide each other |
| Rate over many flows | `detection_filter` counts per tracked address, per Snort instance | thresholds are per source/destination, not global |

## Reporting a gap

There is no upstream request file for Snort. Write the gap in the report (Step 8): the indicator, why Snort cannot see it (probe output, TLS, missing inspector), and what would make it detectable (cleartext variant, decryption point, another sensor). Keep the probe lines as evidence in `$WORK`.
