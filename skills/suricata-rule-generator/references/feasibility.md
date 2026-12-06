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

## DCE/RPC, HTTP and TLS limits measured in US26

Writers met the same Suricata limits in US26 batches 2 and 3 (montimage-projects/security-rule-generator#134). Each row below was measured on Suricata 7.0.17 (arm64) with the batch-3 lab traces: a real Samba 4.19.5 AD DC driven by impacket 0.12.0 (`winreg-modify`), a DCShadow reimplementation against it (`dcshadow`), a Caldera Sandcat HTTP reimplementation and FakeTLS. Rules, probes and output are in `examples/2026-12-06-engine-limits-us26/` (`evidence/run.sh`, `evidence/results.txt`).

| Case | Measured | Consequence |
|---|---|---|
| DCE/RPC request after NTLM authentication over TCP (DRSUAPI, DCShadow) | eve `dcerpc` logged 3 BINDs and 1 REQUEST (opnum 3), never the opnum-5 request; `dcerpc.iface` + `dcerpc.opnum:5` gave 0 alerts in `alert dcerpc` and in `alert tcp` | use the raw-header fallback below (WORKAROUND) |
| DCE/RPC over SMB on the `winreg` pipe | `alert smb` + `dcerpc.iface:338cd001-…` + `dcerpc.opnum:22`: 1 alert | the keywords work there. US26 notes say Suricata parses DCE/RPC in SMB only for some pipes; that was not reproduced on `winreg` and other pipes are untested. Run `$S/suricata.sh probe <trace> smb dcerpc` and a keyword rule on the trace before relying on them for another pipe |
| Request URI and response body in one rule | lint: `rule … mixes keywords with conflicting directions` (`http.uri` is to_server, `file.data` on a response is to_client) | a to_server `noalert` helper sets a flowbit on the request and the to_client rule tests it (below) |
| Raw content after the TLS handshake | `content:"\|17 03 03 03 43\|"` (FakeTLS's fixed-length fake certificate record) gave 0 alerts in Suricata, 1 in Snort on the same trace | with the stock `tls` settings Suricata stops raw inspection once the handshake ends, so post-handshake record sizes are a GAP here. Use the handshake (`tls.*`, `ja3.hash`, ClientHello bytes) or point to `/snort-rule-generator` |

**Fallback: the raw DCE/RPC header behind a flowbits helper.** A `noalert` helper matches the bind or alter_context that names the interface in raw TCP (`|05 00|` at depth 2, packet type `0x0b`/`0x0e` by `pcre`, then the UUID in wire order) and sets a flowbit. The detection rule tests `flowbits:isset` and the request header at fixed offsets: `|05 00 00|`, little-endian drep `|10 00 00 00|` and the opnum at offset 22. The flowbit lives per flow, so another interface's request with the same opnum on that connection also fires (Look-alikes). Big-endian drep and PDUs that do not start a segment are missed (Evasions). The file passed `test_rule.sh` (1 alert on `dcshadow`, 0 on the other three Samba traces):

<!-- snippet: examples/2026-12-06-engine-limits-us26/rules-suricata/1097005.drsuapi_replica_add_raw_dcerpc.rules -->
```text
alert tcp any any -> any any (msg:"SRG-134 helper DRSUAPI bind"; flow:established,to_server; content:"|05 00|"; depth:2; pcre:"/^\x05\x00[\x0b\x0e]/"; content:"|35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2|"; distance:0; flowbits:set,srg134.drsuapi; flowbits:noalert; sid:1097006; rev:1;)
alert tcp any any -> any any (msg:"SRG-134 DCShadow DRSUAPI IDL_DRSReplicaAdd (opnum 5) request"; flow:established,to_server; flowbits:isset,srg134.drsuapi; content:"|05 00 00|"; depth:3; content:"|10 00 00 00|"; offset:4; depth:4; content:"|05 00|"; offset:22; depth:2; reference:url,attack.mitre.org/techniques/T1207/; classtype:attempted-admin; sid:1097005; rev:1;)
```

**Fallback: request and response in two rules.** The helper flags the flow on the request's URI; the alerting rule reads the response body. It passed `test_rule.sh` (1 alert on the Caldera beacon trace, 0 on the HTTP browsing trace):

<!-- snippet: examples/2026-12-06-engine-limits-us26/rules-suricata/1097003.caldera_tasking_response_flowbits.rules -->
```text
alert http any any -> any any (msg:"SRG-134 helper Caldera /beacon POST"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/beacon"; bsize:7; flowbits:set,srg134.caldera; flowbits:noalert; sid:1097008; rev:1;)
alert http any any -> any any (msg:"SRG-134 Caldera C2 tasks domain account discovery (net user/net group in /beacon response)"; flow:established,to_client; flowbits:isset,srg134.caldera; file.data; content:"eyJ"; startswith; base64_decode:bytes 4000,offset 0; base64_data; content:"command"; pcre:"/command[\x5c\x22]{1,8}\x3a\s?[\x5c\x22]{1,8}(net1?(\.exe)?\s+(user|group)|bmV0I(HVzZXI|Gdyb3Vw))/i"; reference:url,attack.mitre.org/techniques/T1087/002/; reference:url,capec.mitre.org/data/definitions/575.html; classtype:trojan-activity; sid:1097003; rev:1;)
```

Test a file with its helpers as one rule set (`test_rule.sh --sid <sid>`; with several alerting rules, `--sid a,b`).

## Reporting a gap

Write the gap in the report (Step 8): the indicator, why Suricata cannot see it (`keywords` output, `probe` output, TLS), and what would make it detectable (cleartext variant, a newer Suricata with the buffer, another sensor). Keep the `keywords` and `probe` lines as evidence in `$WORK`.
