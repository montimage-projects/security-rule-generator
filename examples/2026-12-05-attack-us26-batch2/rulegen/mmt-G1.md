# MMT-Security rules — issue #91 batch 2, group G1 (Impact / DoS techniques)

Engine: **MMT-Security 1.2.20 (a78a4fd)** using **MMT-DPI 1.10.3 (6a0afb46)**, Docker image `attack-us26-b2/mmt:1.2.20` (arm64), via the `mmt-test-rule` / `dpi-lookup` shim in `~/experiments/attack-us26-b2/bin/`. Every attribute each rule reads returned a non-zero extraction count under `probe_attrs.sh` on this DPI build.
Skill: `mmt-rule-generator` v1.17.0, run **unattended**, once per technique.
Where: **everything — image builds, captures and tests — ran on the DGX (`dgx-spark-remote`, Ubuntu 24.04 arm64).** Nothing was built, compiled or run on the Mac. Rule XML and this report were authored on the Mac and copied to the DGX for testing.
Git: no push, PR, issue, commit or any git-state change to the local checkout or the DGX repo copies.

**Overall status: PARTIAL.** Every written rule individually passes its full gate (compile -Werror, attack fires on pcap and pcapng, silent on same- and cross-protocol benign and on background traffic). The PARTIAL is on coverage axes not run: the cyberlab `benign-noise` shared scenario set, `--valgrind`, and `cyberlab profile` capture profiles (reasons below). Rule 329 is additionally PARTIAL (a DPI WORKAROUND).

## Fairness statement

**Given:** only the technique ids and the one-line metadata for group G1's 16 captures (attack name, protocol, tool), plus that they come from CSE-CIC-IDS2018 and the pilot bundle as a layout precedent.

**Looked at (sources, all fetched this run):** `fetch_intel.py` ATT&CK pages for T1498, T1498.001, T1498.002, T1499, T1499.001, T1499.002, T1499.003 and CAPEC pages 125, 482, 490, 469, 488 (plus the MITRE CAPEC STIX mapping bundle); tool/RFC sources — antirez/hping (`hping2.h`: default TTL 64, window 512), Metasploit `auxiliary/dos/tcp/synflood.rb` (PacketFu option-less SYN, random source), NewEraCracker/LOIC (`XXPFlooder.cs`, `frmMain.Designer.cs` default message "U dun goofed"), nullsecuritynet/tools `dnsdrdos.c` (round-robins a resolver list, constant spoofed source, IP TTL 64, UDP checksum 0, qdcount 1, qtype A), jseidl/GoldenEye, grafov/hulk, gkbrk/slowloris (`X-a` drip header, malformed `Accept-language: en-US,en,q=0.5`), shekyan/slowhttptest (`Referer:` strings per version: TESTING_PURPOSES_ONLY v1.8+, a shekyan URL v1.7, a nont.worry URL v1.6), kamorin/DHCPig legacy `pig.py` (random-chaddr DISCOVER flood, ~0.4 s pacing default).

**Not touched:** nothing under `~/datasets/`, `~/experiments/attack-us26-b2/repro`, or any `~/experiments/attack-us26*` path other than my own work dir `~/experiments/attack-us26-b2/rulegen/mmt-G1/`; no CSE-CIC-IDS2018 pcap, CSV, flow label or paper per-technique table was opened, listed, globbed or replayed. The other writers' `rulegen/*-G*` dirs were listed once (not read); their rules in the shared `mmt-rules/` dir (ids 340+) were left untouched. Rules were tested only on lab traffic I generated plus benign traffic I generated and the pilot's committed `background.pcap` (repo lab traffic).

## Lab method (deviation from the cyberlab `run` flow — honest note)

The host allows at most 3 concurrent containers of my own and is shared by 9 writers, so instead of the cyberlab `benign-noise` (~13-container) lab and per-rule `cyberlab run` missions, I built **one** equivalent isolated lab with `harness.sh` and drove it with the real tools and source-faithful emulators:

- **Isolation (matches cyberlab's policy):** one internal Docker bridge `mmtg1net` (`--internal`, `com.docker.network.bridge.inhibit_ipv4=true`, subnet `203.0.113.64/27` [RFC 5737 TEST-NET], no published ports). At most 3 containers (victim `nginx:1.27-alpine`@sha256 pinned; a generator on a pinned `debian:12-slim`@sha256 + `python3-scapy`/`hping3` image labelled `attack-us26-b2-mmtg1`; a `cyberlab/tools:local` tcpdump sidecar in the generator's netns). Torn down after the run; the image I built was removed.
- **Provenance labels** (per rule header and the table): `lab capture` = a real tool's traffic captured on the isolated bridge; `emulator` = a source-faithful Python/scapy reimplementation of the documented wire marker (where the real tool is a Windows GUI, a raw-socket spoofer, or did not build on arm64); `crafted` = a hand-built packet.
- **Not run (→ PARTIAL):** the cyberlab `benign-noise` shared scenario set (win-keepalive, tls-retry-reset, browser-cdn-burst, dns, rdp, smb, internet-scan). As partial stand-ins I added a 45-request `browser_burst` benign (for the HTTP flood threshold) and ran every rule against the pilot's crafted ~250-host `background.pcap`; all stayed silent. `--valgrind` is not supported through the shim (it would wrap the docker client), so the memory-clean check is UNTESTED. `cyberlab profile` capture profiles were not run; I did run the **pcapng** reader gate (below) by hand.

## Per-technique results

| Capture (metadata) | Rule(s) | Provenance | Attack alerts | Benign alerts | Gate |
|---|---|---|---|---|---|
| T1498.001 UDP — UDP flood (Caldera, hping3) | 320 udp_flood | lab capture (hping3 UDP flood) | udpflood: 1 | 0 all benign+bg | PASS |
| T1498.001 UDP1 — UDP flood (LOIC) | 321 loic_udp_message (+320) | emulator (LOIC default "U dun goofed") | loic_udp: 400 (321) / 1 (320) | 0 | PASS |
| T1498.001 UDP2 — UDP flood (LOIC) | 321 (+320) | emulator (same) | loic_udp: 400 / 1 | 0 | PASS |
| T1498.002 DNS — DNS amplification (dnsdrdos) | 322 dns_reflection_query_flood | emulator (multi-resolver; ttl 64, UDP cksum 0, qdcount 1; keyed on spoofed source) | dnsdrdos: 1 | 0 | PASS |
| T1498.002 Chargen — Fraggle (hping3) | 323 fraggle_chargen_broadcast | lab capture (hping3 UDP→port 19 bcast) + crafted directed-bcast | fraggle: 400; fraggle_directed: 200 | 0 | PASS |
| T1498.002 ICMP — Smurf (hping3) | 324 smurf_icmp_broadcast | lab capture (hping3 ICMP→bcast) + crafted directed-bcast | smurf: 400; smurf_directed: 200 | 0 | PASS |
| T1499.001 TCP1 — DoS vs web server (Metasploit) | 325 syn_flood | lab capture (hping3 option-less SYN; ASSUMED module auxiliary/dos/tcp/synflood) | synflood: 1 | 0 | PASS |
| T1499.001 TCP2 — Spoofed SYN flood (hping3) | 325 syn_flood | lab capture (hping3 --rand-source; keyed on destination) | synflood_spoofed: 2 | 0 | PASS |
| T1499.001 TCP3 — LAND (hping3) | 326 land_attack | crafted (src==dst endpoint) | land: 400 | 0 | PASS |
| T1499.002 TCP3 — Low-rate HTTP (Slowhttptest) | 327 slowhttptest_referer | emulator (incomplete request; Referer test marker) | slowhttp: 60 | 0 (incl. goldeneye) | PASS |
| T1499.002 TCP4 — Partial HTTP (Slowloris) | 328 slowloris_drip_header | lab capture (real gkbrk/slowloris.py) | slowloris: 1193 | 0 | PASS |
| T1499.002 DHCP — DHCP starvation (DHCPig, yersinia) | 329 dhcp_starvation | emulator (DHCPig-paced random-chaddr DISCOVER flood) | dhcp_starvation: 1 | 0 | PASS (PARTIAL: DPI WORKAROUND) |
| T1499.002 TCP1 — SYN-ACK reflection (hping3) | 330 synack_reflection_flood | lab capture (hping3 -SA flood) | synackflood: 1 | 0 | PASS |
| T1499.002 TCP2 — TCP reset (ettercap, netwox, nping) | **no rule** | — | — | — | see no-signal list |
| T1499.003 HTTP1 — DoS vs web server (GoldenEye) | 332 http_request_flood | lab capture (real GoldenEye) | goldeneye: 1 | 0 (incl. browser_burst 45-req) | PASS |
| T1499.003 HTTP2 — DoS vs web server (Hulk) | 332 http_request_flood | emulator (HULK markers over real TCP to nginx) | hulk: 1 | 0 | PASS |

**Total: 12 rules written (ids 320–330, 332; 331 skipped), all RESULT PASS. 1 capture left without a rule (reason below).** Rule 332 covers both T1499.003 captures; 320/321 jointly cover the three T1498.001 captures; 325 covers both T1499.001 SYN captures.

**pcapng reader gate:** every rule was re-run on an `editcap -F pcapng` copy of its attack trace; all produced the **same verdict** as on the pcap (no reader-induced change).

**False-positive matrix:** every rule gave 0 alerts on http_benign, dns_benign, syn_benign, icmp_benign, loic_udp_benign, dhcp_benign, slow_benign, browser_burst, and the pilot's `background.pcap` (~250 hosts of crafted mixed benign traffic).

## No-signal list (capture with no rule)

- **T1499.002 TCP2 — TCP connection reset (ettercap / netwox / nping).** No rule. A forged/injected RST is byte-identical to a legitimate RST; telling them apart needs per-flow TCP sequence-validity state that MMT-Security does not track, and benign traffic is full of RSTs (the cyberlab `tls-retry-reset` benign scenario is retried HTTPS answered by RSTs). A plain RST-rate rule was considered and rejected for unacceptable false-positive risk on CIC-IDS2018 benign traffic, which the benchmark scores on FPR.

## DPI gap / workaround (rule 329)

MMT-DPI 1.10.3's `dhcp` dissector exposes **no protocol fields** — `dpi-lookup proto dhcp` lists only generic `p_hdr/p_data/p_payload/packet_count/...`. DHCP-starvation detection needs the client MAC (chaddr), so rule 329 hand-parses `udp.p_payload`: it locates the DHCP magic cookie (0x63825363) and reads the 6-byte chaddr 208 bytes before it (BOOTP chaddr at offset 28, cookie at 236), anchoring on the cookie to be robust to the UDP-header offset. This is a **WORKAROUND** → rule 329 is **PARTIAL**. DPI request (note only; no issue opened — unattended, read-only): add dissected `dhcp.msg_type`, `dhcp.chaddr`, `dhcp.xid`, `dhcp.option.*`. See `lab/mmt/G1/dpi-request-329-dhcp-fields.md`.

## Exact test commands (on the DGX)

```bash
ssh dgx-spark-remote
. ~/experiments/attack-us26-b2/bin/env.sh
cd ~/experiments/attack-us26-b2/rulegen/mmt-G1
docker build -t attack-us26-b2-mmtg1/gen:local genimg/      # debian:12-slim@sha256 + python3-scapy + hping3
bash harness.sh up                                          # isolated internal no-egress lab

# representative captures (full list in gen.py / harness invocations)
bash harness.sh cap udpflood  'hping3 -2 -p 80 -c 500 -i u1500 -d 0 203.0.113.66' 5          # real hping3
bash harness.sh cap synflood_spoofed 'hping3 -S -p 80 -c 600 -i u1200 --rand-source 203.0.113.66' 5
bash harness.sh cap synackflood 'hping3 -SA -p 80 -c 500 -i u1500 203.0.113.66' 5
bash harness.sh cap smurf   'hping3 -1 -a 203.0.113.66 -i u2000 -c 400 203.0.113.95' 5
bash harness.sh cap fraggle 'hping3 -2 -p 19 -a 203.0.113.66 -i u2000 -c 400 203.0.113.95' 5
bash harness.sh cap slowloris 'python3 /src/slowloris.py 203.0.113.66 -p 80 --sleeptime 1' 7 # real tool
bash harness.sh cap goldeneye 'python3 /src/goldeneye.py http://203.0.113.66/ -w 2 -s 4' 2    # real tool
bash harness.sh cap land 'python3 /gen.py land' 4                 # crafted
bash harness.sh cap loic_udp 'python3 /gen.py loic_udp' 5         # emulator
bash harness.sh cap dnsdrdos 'python3 /gen.py dnsdrdos' 5         # emulator (multi-resolver, spoofed src)
bash harness.sh cap dhcp_starvation 'python3 /gen.py dhcp_starvation' 18   # emulator (DHCPig pacing)
bash harness.sh cap slowhttp 'python3 /gen.py slowhttp' 6         # emulator
bash harness.sh cap hulk 'python3 /gen.py hulk' 5                 # HULK markers over real TCP

# each rule: compile -Werror, attack fires (pcap + pcapng), all benign + background silent
mmt-test-rule --rule rules/<id>.<name>.xml --id <id> --attack pcap/<attack>.pcap \
   --benign pcap/<same-proto-benign>.pcap --benign pcap/background.pcap ...
# pcapng gate: editcap -F pcapng pcap/<attack>.pcap pcap/<attack>.pcapng ; rerun with --attack <attack>.pcapng
```

## Residual risks and evasions

- **Thresholds and low-and-slow / distributed floods.** Rate rules: 320 ≥300/s per (src,dst,dport); 322 ≥300/s per spoofed source; 325 ≥200/s per (dst,dport); 330 ≥200/s per dst; 332 ≥80/s per (src,dst); 329 ≥30 distinct MAC per 15 s. All overridable via `MMT_SEC_*` env. A flood kept below the per-window threshold, or a many-source DDoS where each source stays low, evades the per-key rate rules (322/330 key on the destination/victim, so they survive source spoofing and aggregate a distributed flood at the target; 320/325 aggregate by destination too for 325, by source+dest for 320).
- **benign-noise / valgrind / capture-profiles UNTESTED** (container budget / shim limit) — the main reason the overall status is PARTIAL. Per-rule benign gates and the background-traffic run passed, but the shared scenario library was not exercised.
- **325 option-less-SYN evasion:** adding TCP options to flood SYNs evades `data_offset == 5`; kept for low FP (real clients send options). **325 provenance** is hping3 option-less SYN, which matches Metasploit's PacketFu option-less SYN; the exact Metasploit module is ASSUMED (`auxiliary/dos/tcp/synflood`).
- **322** also keys on UDP checksum 0, a dnsdrdos-specific tell; a DNS-reflection tool that computes checksums would still be caught by the TTL-64 + qdcount-1 + rate clauses but with lower confidence.
- **Emulator traffic:** LOIC (321), dnsdrdos (322), HULK (332/HTTP2), slowhttptest (327), DHCPig (329) are source-faithful reimplementations of the documented wire markers, generated live on the isolated bridge (so timing is real), not the real binaries. GoldenEye, slowloris, hping3 captures are the real tools.
- **323/324** match both an Ethernet-broadcast request and a directed broadcast seen upstream as unicast-L2 to an x.x.x.255 address; a capture taken at the victim showing only the amplified *replies* (not the broadcast request) would not match — the rules detect the request side the tool emits.
- **329** is a payload-parse WORKAROUND validated on the DHCPig DISCOVER layout; a client that pads/reorders options differently could shift offsets (mitigated by anchoring on the magic cookie).

## Files

- Rules: `examples/2026-12-05-attack-us26-batch2/mmt-rules/{320,321,322,323,324,325,326,327,328,329,330,332}.*.xml` (each with the Attack / Signal / Sources / References / Thresholds / Evidence header comment).
- Lab: `examples/2026-12-05-attack-us26-batch2/lab/mmt/G1/` — `gen.py` (emulators/crafted generators), `harness.sh` (isolated-lab driver), `pcap/*.pcap` (test captures, each < 1 MB) with `SHA256SUMS`, `intel/` (ATT&CK pages fetched this run), `dpi-request-329-dhcp-fields.md`.
- Steps 7 (check/ integration) and 9 (PR) of the skill were **not** performed: read-only on the checkout, unattended (no commit, PR or issue), as instructed.
