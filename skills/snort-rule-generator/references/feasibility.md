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

## DCE/RPC and TLS limits measured in US26

Writers met the same Snort limits in US26 batches 2 and 3 (montimage-projects/security-rule-generator#134). Each row below was measured on Snort 3.7.3.0 (arm64) with the batch-3 lab traces: a real Samba 4.19.5 AD DC driven by impacket 0.12.0 (`winreg-modify`, `winreg-query`), a DCShadow reimplementation against it (`dcshadow`), and FakeTLS. Rules, probes and output are in `examples/2026-12-06-engine-limits-us26/` (`evidence/run.sh`, `evidence/results.txt`).

| Case | Measured | Consequence |
|---|---|---|
| `dce_iface` + `dce_opnum` on an authenticated DCE/RPC session over SMB (MS-RRP winreg, NTLM) | `dce_iface:uuid 338cd001-…,any_frag; service:netbios-ssn` alone: 2 alerts; adding `dce_opnum:"22"`: 0 alerts, although `dce_smb` counted `requests=8` | the opnum cannot be tested on an authenticated session: use the raw-header fallback below |
| `dce_iface` on sealed DCE/RPC over TCP (DRSUAPI) | 0 alerts with or without `dce_opnum:"5"` and `service:dcerpc`, although `dce_tcp` counted `binds=3 requests=3 auth3s=2` | same fallback |
| `dce_opnum` list | `dce_opnum:"6,22"` fails lint (`invalid argument dce_opnum: = "6,22"`); a range, `dce_opnum:"6-8"`, loads | one rule per opnum outside a range, or the fallback |
| `dce_iface` with no service | lint warns `has no service with dce_iface`; 0 alerts | add `service:netbios-ssn` (SMB) or `service:dcerpc` (TCP) |
| TLS certificate fields | `snort.sh buffers 'cert\|ssl\|tls'` lists no buffer; the `ssl` inspector only counts certificates | a rule on the certificate subject, issuer or SAN is a GAP. Raw bytes after the handshake stay visible: `content:"\|17 03 03 03 43\|"` (FakeTLS's fixed-length fake certificate record) gave 1 alert |

**Fallback: the raw DCE/RPC header behind a flowbits helper.** A `flowbits:noalert` helper matches the bind or alter_context that names the interface (`|05 00|`, packet type 11–14 by `byte_test`, then the UUID in wire order) and sets a flowbit. The detection rule tests `flowbits:isset`, the request header (`|05 00 00|`, the first-fragment flag by `byte_test:1,&,0x01`, little-endian drep `|10 00 00 00|`) and the opnum at its fixed offset. Over SMB2 the PDU sits after the SMB2 header, so the rule anchors `|FE|SMB` first and walks with `distance`/`within`; over TCP it sits at the start of the payload. The flowbit lives per TCP connection, not per pipe or context: another interface's request with the same opnum on that connection also fires, so say so under Look-alikes. Big-endian drep and PDUs that do not start a segment are missed (Evasions). Both files below passed `test_rule.sh` (1 alert on the attack trace, 0 on the other three Samba traces). The verdict is WORKAROUND (a parsed option exists but does not match).

Remote registry write over SMB (MS-RRP BaseRegSetValue, opnum 22):

<!-- snippet: examples/2026-12-06-engine-limits-us26/rules-snort/1096010.winreg_setvalue_raw_dcerpc.rules -->
```text
alert tcp any any -> any [139,445] ( msg:"SRG-134 helper - DCE/RPC bind to MS-RRP winreg over SMB"; flow:to_server,established; content:"|FE|SMB",offset 4,depth 4; content:"|05 00|"; byte_test:1,>=,11,0,relative; byte_test:1,<=,14,0,relative; content:"|01 d0 8c 33 44 22 f1 31 aa aa 90 00 38 00 10 03|",distance 0; flowbits:set,srg134.winreg_bound; flowbits:noalert; sid:1096011; rev:1; )
alert tcp any any -> any [139,445] ( msg:"SRG-134 remote registry modification - MS-RRP BaseRegSetValue (opnum 22) request on a winreg-bound SMB session"; flow:to_server,established; flowbits:isset,srg134.winreg_bound; content:"|FE|SMB",offset 4,depth 4; content:"|05 00 00|",distance 0; byte_test:1,&,0x01,0,relative; content:"|10 00 00 00|",distance 1,within 4; content:"|16 00|",distance 14,within 2; classtype:attempted-admin; reference:url,attack.mitre.org/techniques/T1112/; reference:url,capec.mitre.org/data/definitions/203.html; sid:1096010; rev:1; )
```

DCShadow DRSUAPI IDL_DRSReplicaAdd (opnum 5) over TCP:

<!-- snippet: examples/2026-12-06-engine-limits-us26/rules-snort/1096015.drsuapi_replica_add_raw_dcerpc.rules -->
```text
alert tcp any any -> any any ( msg:"SRG-134 helper - DCE/RPC bind to DRSUAPI"; flow:to_server,established; content:"|05 00|",depth 2; byte_test:1,>=,11,2; byte_test:1,<=,14,2; content:"|35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2|",distance 0; flowbits:set,srg134.drsuapi_bound; flowbits:noalert; sid:1096016; rev:1; )
alert tcp any any -> any any ( msg:"SRG-134 DCShadow rogue DC - DRSUAPI IDL_DRSReplicaAdd (opnum 5) request"; flow:to_server,established; flowbits:isset,srg134.drsuapi_bound; content:"|05 00 00|",depth 3; byte_test:1,&,0x01,3; content:"|10 00 00 00|",offset 4,depth 4; content:"|05 00|",offset 22,depth 2; classtype:attempted-admin; reference:url,attack.mitre.org/techniques/T1207/; sid:1096015; rev:1; )
```

Test a file with its helper as one rule set (`test_rule.sh --sid <sid>`; with several alerting rules, `--sid a,b`). Before writing the fallback, run `$S/snort.sh probe <trace> dce_smb dce_tcp`: requests counted but no match from `dce_opnum` is the case above.

## Reporting a gap

There is no upstream request file for Snort. Write the gap in the report (Step 8): the indicator, why Snort cannot see it (probe output, TLS, missing inspector), and what would make it detectable (cleartext variant, decryption point, another sensor). Keep the probe lines as evidence in `$WORK`.
