# snort-G2 — issue #91 batch 2, blind Snort 3 rule writer (group G2)

**Result: PARTIAL.** 16 alerting rules plus 1 flowbits helper (17 rules loaded) for 12 of the 13 captures. Every rule passed `test_rule.sh` with `RESULT PASS` on its own attack traces, on all 11 benign traces of this group (0 alerts) and on the `--profiles rule-test` capture-profile gate. The run is PARTIAL rather than COMPLETE for three reasons:
- The TeamViewer rules rest on crafted traces.
- cyberlab's default `benign-noise` scenarios were not run: they need 13 containers per run, above the 3-container cap of this run.
- Step 7 (`tests/` registration and regression) was skipped, because the rules live in a private scratch repo on the DGX.

For T1133, no rule was written (no signal).

- **Engine:** `INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0` (Snort 3.7.3.0, DAQ 3.0.19, alpine 3.22 pinned; DGX Spark arm64)
- **Skill:** snort-rule-generator 1.9.0 from `~/workspace/montimage-projects/srg-attack-us26-b2` @ f0f4c4d (read-only); cyberlab 1.8.0 @ 123cef8 (local checkout, session `snort-G2`)
- **Run mode:** unattended. Every gate took the recommended answer. Nothing was pushed, committed or filed, and no PR was opened. The local checkout's git state was not touched.
- **Where it ran:** every build, capture and test ran on `dgx-spark-remote` in `~/experiments/attack-us26-b2/rulegen/snort-G2/` (own rules repo `repo/`, labs `repo/labs/`, evidence `evidence/`). The Mac only received the copies.
- **sid range:** 1091201–1091225 used (rev 1). No other sid is used.

**Dataset labelling:** attack-capture level, based only on the given metadata (one attack pcap per technique, named by capture). Rule shape: per-packet or per-flow alerts on the attack traffic. The dataset paper and documentation were not consulted, under the fairness rule.

## Fairness statement

- **Given:** the 13 technique ids, each with its one-line metadata (technique, tactic, attack, protocol, tool) from the batch prompt.
- **Looked at:**
  - ATT&CK pages fetched in this run with `fetch_intel.py`: T1048, T1048.003, T1071, T1071.004, T1133, T1205, T1205.001, T1219, T1557, T1557.003, T1565, T1565.002, T1571, T1595, T1595.002, T1595.003. All exited 0; the outputs are in `intel/` on the DGX.
  - Tool source and documentation: Caldera stockpile (master tarball sha256 5f1fbff1…), nDPI `teamviewer.c` (sha256 35d96a0b…), DHCPig repository metadata (tags, commit messages), and the Kali packages of dnschef, dhcpig, knockd, dnscat2, nmap, dirb and gobuster.
  - Tool, protocol and documentation pages fetched in this run into `pub/pages/` on the DGX, each with its sha256: dnscat2 README.md and doc/protocol.md, nmap nselib/http.lua and nse-usage.html, the dirb home page, the gobuster README, dnschef.py (master), the hping3(8) man page, the knock README, and RFC 4253, RFC 6891 and RFC 2131.
  - Fresh downloads of ET Open (suricata-7.0.3 tarball, sha256 314652ab…) and Talos snort3-community (sha256 08b11a25…), into `pub/`.
  - Lab traffic generated in this run, and nothing else.
- **Not touched:**
  - `~/datasets/`.
  - `~/experiments/attack-us26-b2/repro`, `harness` and `mmt-image`, and other `attack-us26*` directories.
  - Other writers' `rulegen/*` directories: one `ls -la` at start-up listed their contents (all empty except a `cl.env` file name in suricata-G3); nothing in them was opened.
  - `examples/2026-12-02-attack-us26` (pilot captures and profiles), on both hosts.
  - No CSE-CIC-IDS2018 data, flow labels or paper tables, and no dataset replay. No rule was tuned on evaluation traffic.

## Results per technique

| Capture | Rule ids | Evidence provenance | Attack alerts | Benign alerts (own benign) | Gate |
|---|---|---|---|---|---|
| T1048.003-Exfiltration_Over_Alternative_Protocol-TCP | 1091201 | lab capture (source-faithful emulator: Caldera ability d754878c commands run verbatim, curl 8.23 → pyftpdlib) | 2 | 0 | PASS |
| T1048.003-Exfiltration_Over_Alternative_Protocol-ICMP | 1091203 | lab capture (real hping3 3.0.0-alpha-2) | 7 | 0 | PASS |
| T1071.004-Application_Layer_Protocol-DNS | 1091205, 1091206 | lab capture (real dnscat2 0.07 client and server: unencrypted session `attack-plain`, plus encrypted runs where the server answered NXDOMAIN) | 1091205: 21 (direct) / 1091206: 29 (plain session) + 11 (encrypted) | 0 / 0 | PASS |
| T1133-External_Remote_Services | no rule | — | — | — | no signal (see below) |
| T1205.001-Traffic_Signaling-TCP | 1091209 | lab capture (real knock 0.8 → knockd 0.8) | 6 | 0 | PASS (weak; see risks) |
| T1219-Remote_Access_Software-UDP | 1091212, 1091213 | CRAFTED (synthetic, nDPI/ET bytes) | 12 / 3 | 0 / 0 | PASS on crafted traces (PARTIAL) |
| T1219-Remote_Access_Software-TCP | 1091211 | CRAFTED (synthetic, nDPI/ET bytes) | 3 | 0 | PASS on crafted traces (PARTIAL) |
| T1557.003-Adversary-in-the-Middle-DHCP | 1091215 | lab capture (real dhcpig 2.7.3 → dnsmasq; rogue-server half not traced) | 8 | 0 | PASS |
| T1565.002-Data_Manipulation-UDP | 1091217 (+ helper 1091218) | lab capture (real dnschef 0.4; benign dnsmasq) | 5 | 0 | PASS (EDNS queries only) |
| T1571-Non-Standard_Port-SSH | 1091219 | lab capture (real OpenSSH 10.6p2, -p 2200 vs 22) | 3 | 0 | PASS |
| T1595.002-Active_Scanning-TCP | 1091221, 1091222 | lab capture (real nmap 7.99 -sV --script vuln → nginx) | 2356 / 1 | 0 / 0 | PASS |
| T1595.003-Active_Scanning-HTTP1 | 1091223, 1091224 | lab capture (real dirb 2.22 → nginx) | 1 / 4557 | 0 / 0 | PASS |
| T1595.003-Active_Scanning-HTTP2 | 1091225 (+ 1091224 in the HTTP1 file) | lab capture (real gobuster 3.8.2 → nginx) | 4615 (1091224: 4557) | 0 | PASS |

Every rule also gave **0 alerts on all 11 benign traces of this group**:
- the 9 lab benign traces;
- the crafted TeamViewer benign trace;
- the shared `sg2-benign-mix` office trace (web, DNS, SSH on 22, FTP, pings).

The attack traces of the other G2 techniques were replayed as `--extra`. The only cross-hit is 1091224 (404 burst), which fired on the nmap vuln scan (2133 alerts, a true reconnaissance alert); no other rule alerted on another technique's trace.

**Capture-profile gate.** `--profiles rule-test` (checksum-bad and pcapng copies of each lab's traces) passed for every rule. NOTE: the lab captures carry offloaded (unset) TCP/UDP checksums, so replaying the lab traces needs Snort's `-k none` (`checksum_mode: none`). This is a lab artefact: it says nothing about the dataset pcaps.

### No-signal list

- **T1133-External_Remote_Services — no rule.**
  - **What the capture is:** an OpenVPN session opened with stolen credentials from an unauthorised device.
  - **Why there is no signal:**
    - The wire shows only OpenVPN control and data packets. Credentials and certificates travel inside the TLS handshake carried in P_CONTROL packets; under TLS 1.3 the client certificate is encrypted.
    - Nothing distinguishes an unauthorised device or a stolen credential from the legitimate user's session.
    - An "OpenVPN handshake seen" rule would only flag protocol presence, which is legitimate business use in most enterprises. This is the batch prompt's own no-signal case.
  - **Possible later work:** a protocol-presence policy rule on the P_CONTROL_HARD_RESET_CLIENT_V2 opcode (0x38 on UDP/1194), kept out of this rule set on purpose.
- **Partial gaps inside the techniques that do have rules:**
  - **Rogue DHCP server** (the "servidor DHCP" half of T1557.003): spotting an unexpected DHCPOFFER source needs a baseline of the legitimate servers, which Snort cannot learn from the trace (skill `feasibility.md`, *Known limits*). Only the DHCPig starvation half is detected.
  - **Knock order** (T1205.001): Snort flowbits are per-flow, so the order across the knock flows cannot be checked.

## Exact test commands (on the DGX)

```bash
. ~/experiments/attack-us26-b2/bin/env.sh; S=$SRG/skills/snort-rule-generator/scripts
cd ~/experiments/attack-us26-b2/rulegen/snort-G2/repo
# traces: cyberlab (session snort-G2)
CL=$CYBERLAB_DIR/skills/cyberlab/scripts
$CL/cyberlab run labs/<lab> <mode>                                   # lab captures (scripts/runlab.sh)
$CL/cyberlab craft labs/1091211.sg2_teamviewer <trace>.pcap --script gen.py   # crafted TeamViewer traces (scripts/craft.sh)
# per rule: own attack traces, all 11 benign traces, other G2 attack traces as --extra (scripts/final.sh)
$S/test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid> --attack labs/<lab>/out/<attack>.pcap \
  --benign labs/<each G2 lab>/out/benign.pcap ... --benign labs/sg2-benign-mix/out/mix.pcap \
  --extra <other G2 attack traces> --evidence ../evidence/final-<sid>
# capture profiles (scripts/profiles.sh)
$S/test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid> --attack <own attack> --benign <own benign> \
  --profiles rule-test --cyberlab $CL --evidence ../evidence/profiles-<sid>
# whole G2 set together: PASS lint, 17 rule(s) loaded: text rules 236 = baseline 219 + 17
$S/snort.sh lint --rules all-G2.rules
```

The per-sid rule files (`repo/rules/<sid>.<name>.rules`) are exactly the blocks concatenated into `rules/<technique>.rules`. The logs are under `lab/snort/G2/evidence/` (`final-<sid>.log`, `profiles-<sid>.log`, `summary.txt` per run), and the scripts under `lab/snort/G2/scripts/`.

## Labs and traces

Every lab is a cyberlab mission in `lab/snort/G2/labs/<lab>/` (mission.md, mechanism.md, expect.json, docker-compose.yml, victim.sh/gen.sh, `out/*.provenance.json`, `out/verify.json`, `out/*.md`). They all use one tool image, `snortg2/kali-tools:20261205`:
- **Built from:** `lab/snort/G2/img/Dockerfile` (Kali rolling pinned by digest; every tool pinned by package version).
- **Image id:** sha256:1b3a4731….
- **Network:** each lab is internal, with no Internet access.

The pcaps are copied only when under 1 MB (`lab/snort/G2/SHA256SUMS`). Three traces stay on the DGX only:
- nmap `attack.pcap`, 2.0 MB, sha256 ae29cf53eb2e…;
- dirb `attack-dirb.pcap`, 4.5 MB, sha256 4fb97a07e16f…;
- gobuster `attack-gobuster.pcap`, 2.6 MB, sha256 cc17e8075b19….

No dataset traffic is included.

## Residual risks and evasions

- **1091209 (knockd) is the weakest rule.**
  - It keys on the packaged default knock ports, so a custom sequence evades it.
  - Two SYNs within 5 s from one host to a real service on 9000 or 7000, or SYN retransmissions to a filtered 9000, would false-positive.
- **1091217 (dnschef) fires only when the victim's query carried EDNS.**
  - The Windows stub resolver and glibc without `edns0` send no OPT record, so a dnschef reply to them is not detected.
  - Without the EDNS condition, the rule fired on dnsmasq local answers in the lab benign trace (also AA+RA, TTL 0). The condition is the price of a silent benign gate.
- **1091206 (hex DNS tunnel)** can fire on a host making more than 10 hex-hash reputation lookups a minute (mail gateways, AV clouds).
- **1091224 (404 burst)** fires on link checkers and crawlers. It also fires on any wordlist scanner, which is the intent.
- **TeamViewer (1091211–1091213):**
  - Traces are crafted from nDPI and ET byte descriptions: header bytes are sourced, timing and framing are untested.
  - The 443/80 fallback is not covered.
  - 1091213 also fires on authorised TeamViewer use and on visits to get.teamviewer.com.
- **dnscat2:**
  - With encryption on, the Kali dnscat2-server 0.07 answered NXDOMAIN under Ruby 3, so `attack.pcap` and `attack-direct.pcap` hold only the client's SYN retransmissions.
  - The unencrypted run (`attack-plain.pcap`: `--no-encryption` against `--security=open`) establishes a real session: exec output, then MSG polls whose first label is 18 hex digits.
  - 1091206 was lowered from 20 to 16 hex digits after this trace showed the polls. It fires on the plain session (29 alerts) and on the encrypted SYNs (11 alerts).
  - A full encrypted session is untested; its packets carry an extra nonce and signature, so they are longer than the plain ones.
- **DHCPig:**
  - The lab ran the 2.7.3 rewrite (Kali), whose safety logic stopped after 12 DISCOVERs without draining the pool.
  - The classic pig.py floods much harder but shares the DE:AD: MAC prefix (commit 8d117166).
  - The rule does not rely on rate, so it works for both. A tool run with `--client-mac` or a patched prefix evades it.
- **Caldera (1091201)** is ability-specific: a renamed RemoteName, FTPS, or the HTTP exfiltration abilities evade it.
- **nmap (1091221/1091222)** is evaded by `--script-args http.useragent=…` plus scripts that skip the 404 probe, and by non-HTTP targets (the -sV probes alone are not detected).
- **Not tested:**
  - **cyberlab default benign set** (`benign-noise`: win-keepalive, tls-retry-reset, browser-cdn-burst, dns, rdp, smb, internet-scan): UNTESTED, because one run needs 13 containers (cap 3). The 11 G2 benign traces stand in for it.
  - **CIC-IDS2018 FPR:** not measured here (fairness).
- **Environment notes:**
  - The Kali nmap binary needs `cap_add: NET_RAW, NET_ADMIN` (file capabilities).
  - dnsmasq ran with `--no-ping` in the DHCP lab, so that it offers at once.
  - The DGX keeps the image `snortg2/kali-tools:20261205`; remove it with `docker rmi` when the batch is done.
  - All lab containers and networks were torn down by cyberlab.

## How the attack works and how the rule detects it

### 1091201 — Caldera FTP exfiltration (T1048.003, TCP)

**Attack.** Caldera's stockpile ability d754878c ("Exfil Compressed Archive to FTP Server") runs on a compromised host after the staging and "Compress staged directory" abilities. It uploads the archive with `curl -T ARCHIVE ftp://SERVER/REMOTENAME` (Windows: FtpWebRequest), where REMOTENAME = `<yyyymmddHHMMSS>-exfil-<paw>-<archive name>`. FTP sends the file name in cleartext in the STOR command.

**Signal.** The STOR argument has Caldera's fixed form: 14 digits, "-exfil-", the agent paw, "-", then the archive name. Ordinary uploads do not use the literal "-exfil-" right after a 14-digit timestamp.

**Rule logic.** tcp to_server established; content "STOR " depth 5; content "-exfil-" within 40 (fast pattern); pcre ^STOR\s+\S*?\d{14}-exfil-[^\s/-]+-\S. No threshold.

**Look-alikes.** Uploads of files whose names contain "-exfil-" after a 14-digit date (unlikely). Lab benign: STOR report-q4.txt, backup-20261205.tar.gz, LIST and RETR all stayed silent.

**Evasions.** Renaming RemoteName in the ability, FTPS/SFTP (encrypted control channel), or HTTP exfiltration abilities. The rule is Caldera-specific, not a generic FTP exfiltration detector.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1048/003/
- Detection: https://github.com/mitre/stockpile/blob/master/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml

**References.**
- ATT&CK: T1048.003 https://attack.mitre.org/techniques/T1048/003/, T1048 https://attack.mitre.org/techniques/T1048/
- CVE: none found — searched: fetch_intel.py T1048.003, stockpile ability, ET Open

### 1091203 — hping3 ICMP exfiltration (T1048.003, ICMP)

**Attack.** `hping3 -1 -E <file> -d <size>` sends ICMP echo requests whose data is read from the file, chunk by chunk. The receiver collects the data from a capture. Standard ping tools fill the data with a fixed pattern instead: Linux/BSD use a timestamp followed by incrementing bytes, Windows uses the alphabet.

**Signal.** Echo requests with more than 32 data bytes that hold none of the standard fill patterns, repeated from one source. The lab capture shows a CSV of credentials in the data.

**Rule logic.** icmp itype 8 icode 0; dsize >32; negated contents |10..17|, |08..0F|, "abcdefghijklmnopqrstuvw", |ABCD x4|, zero fill at depth 8; detection_filter by_src count 5 / 60 s.

**Look-alikes.** Monitoring tools with custom ping payloads, large pings with a random payload (some network testers), ICMP-based tunnels of other tools (which are true positives). Lab benign: iputils at 56 and 1200 bytes, Windows-style 32 bytes, BSD-style: 0 alerts.

**Evasions.** Padding the data with a standard pattern, fewer than 5 packets per minute, payloads of 32 bytes or fewer, or echo replies instead of requests. hping3 also writes the ICMP sequence number in host byte order (0, 256, 512 ... in the lab), but Snort cannot test that with a bitmask, so the rule does not use it.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1048/003/
- Detection: https://rules.emergingthreats.net/open/ (ET 2027763 ICMP backdoor tunnel pattern), https://linux.die.net/man/8/hping3

**References.**
- ATT&CK: T1048.003 https://attack.mitre.org/techniques/T1048/003/, T1048 https://attack.mitre.org/techniques/T1048/
- CVE: none found — searched: fetch_intel.py T1048.003, ET Open

### 1091205 — dnscat2 direct-mode query (T1071.004)

**Attack.** The dnscat2 client tunnels a C2 session through DNS. It hex-encodes each tunnel packet into the labels of a query name. When no domain is configured, it sends the queries straight to the server address with the prefix "dnscat.".

**Signal.** A DNS query whose QNAME starts with the label "dnscat" is the tool's own marker.

**Rule logic.** udp -> 53; content |06|dnscat at offset 12 depth 7 nocase (fast pattern); QR bit clear.

**Look-alikes.** Queries for a host really named dnscat.* (rare). Lab benign: 30+ ordinary lookups, 0 alerts.

**Evasions.** Domain mode (covered by 1091206), a patched prefix, DNS over TCP/DoH.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1071/004/
- Detection: https://github.com/iagox86/dnscat2 (README: dnscat. prefix in direct mode)

**References.**
- ATT&CK: T1071.004 https://attack.mitre.org/techniques/T1071/004/
- CVE: none found — searched: fetch_intel.py T1071.004, ET Open, Talos community

### 1091206 — DNS tunnel with long hex first label (T1071.004)

**Attack.** In domain mode, dnscat2 queries `<hex>`.`<attacker domain>`. Each query carries one hex-encoded tunnel packet (packet id, type, session id, data). The client polls at least once a second, so the queries keep coming even when idle.

**Signal.** Many queries from one source whose first label is 16-63 bytes and starts with 16 hex digits. A MSG header alone is 9 bytes, so even an empty poll carries an 18-digit label.

**Rule logic.** udp -> 53; |00 01 00 00 00 00| at offset 4 (1 question, no answer/authority); QR clear; pcre ^.{12}[\x10-\x3f][0-9a-f]{16} (si); detection_filter by_src count 10 / 60 s.

**Look-alikes.** Hash-reputation lookups (Team Cymru MHR, AV clouds) and hex tracking subdomains. They are single lookups that stay under 10 per minute in the lab, but a mail gateway that looks up many hashes could exceed the threshold. Lab benign: 3 hash-style names, 0 alerts.

**Evasions.** Base32 or other encodings (iodine, dns2tcp), a slower poll rate (<10/min), or a first label shorter than 16 characters.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1071/004/
- Detection: https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md

**References.**
- ATT&CK: T1071.004 https://attack.mitre.org/techniques/T1071/004/
- CVE: none found — searched: fetch_intel.py T1071.004, ET Open, Talos community

### 1091209 — Port knocking on knockd default knock ports (T1205.001)

**Attack.** knockd watches the interface with libpcap. When one source sends SYNs to a configured port sequence within seq_timeout, it runs a command, typically opening SSH for that IP. The packaged config uses 7000,8000,9000 to open, the reverse to close, and 12345,54321,24680,13579 for HTTPS.

**Signal.** Bare SYNs from one source to several of the default knock ports within 5 s. Port 8000 is left out because it is a common web port.

**Rule logic.** tcp any -> [7000,9000,12345,54321,24680,13579]; flow stateless; flags S (ignore ECN bits); detection_filter by_src count 2 / 5 s. Snort cannot check the order across flows.

**Look-alikes.** A client that opens two connections within 5 s to a real service on port 9000 or 7000 (e.g. php-fpm, SonarQube or Portainer on 9000), or SYN retransmissions to a filtered 9000/7000. Lab benign: 6 connections to 8000 and 1 to 9000, 0 alerts.

**Evasions.** A custom knock sequence (the usual case in hardened setups), UDP knocks, single-packet authorization (fwknop).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1205/001/
- Detection: none found — searched: ET Open, Talos community (no knockd rule); knockd.conf of the Kali knockd 0.8 package used as the source

**References.**
- ATT&CK: T1205.001 https://attack.mitre.org/techniques/T1205/001/, T1205 https://attack.mitre.org/techniques/T1205/
- CVE: none found — searched: fetch_intel.py T1205.001

### 1091211 — TeamViewer on TCP 5938 (T1219)

**Attack.** TeamViewer clients connect to TeamViewer routers on TCP 5938 (falling back to 443/80) and carry the remote-control session in TeamViewer's own framing: command frames start 0x17 0x24, keep-alives are 17 24 1B 00 00, data frames 0x11 0x30.

**Signal.** A client payload on TCP 5938 that starts with 17 24.

**Rule logic.** tcp any -> any 5938; flow to_server established; content |17 24| depth 2.

**Look-alikes.** Other software on port 5938 whose payload starts 17 24 (none known). Benign (crafted): HTTP on 5938, TLS on 443: 0 alerts.

**Evasions.** The 443/80 fallback (not covered), a different framing in newer versions. The evidence is CRAFTED from the nDPI/ET byte descriptions; no real client was run.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1219/
- Detection: https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c, https://rules.emergingthreats.net/open/ (ET 2008794/2008795)

**References.**
- ATT&CK: T1219 https://attack.mitre.org/techniques/T1219/
- CVE: none found — searched: fetch_intel.py T1219, ET Open

### 1091212 — TeamViewer on UDP 5938 (T1219)

**Attack.** For direct (UDP) connections TeamViewer exchanges datagrams on port 5938. nDPI identifies them by a payload longer than 13 bytes with 17 24 at bytes 11-12; byte 0 is a counter that starts at 0.

**Signal.** A UDP datagram to or from port 5938, longer than 13 bytes, with 17 24 at offset 11.

**Rule logic.** udp any any <> any 5938; dsize >13; content |17 24| offset 11 depth 2.

**Look-alikes.** Other UDP applications on 5938 (none known). Benign (crafted): RTP-like UDP carrying 17 24 on port 5004: 0 alerts.

**Evasions.** UDP on other ports (P2P hole punching on random ports), framing changes. The evidence is CRAFTED.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1219/
- Detection: https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c

**References.**
- ATT&CK: T1219 https://attack.mitre.org/techniques/T1219/
- CVE: none found — searched: fetch_intel.py T1219, ET Open

### 1091213 — DNS lookup of TeamViewer infrastructure (T1219)

**Attack.** Before it connects, a TeamViewer client resolves TeamViewer master, router and ping servers under teamviewer.com. ET ships an RMM policy rule for these lookups (2060630).

**Signal.** A DNS query for a name ending in teamviewer.com, other than www.teamviewer.com.

**Rule logic.** udp -> 53; content |0A|teamviewer|03|com|00| nocase (fast pattern); not |03|www|0A|teamviewer|03|com|00|; QR clear.

**Look-alikes.** Users visiting other TeamViewer web hosts (get.teamviewer.com, login.teamviewer.com) and authorised TeamViewer use. Benign (crafted): www.teamviewer.com and teamviewer.com.example.net: 0 alerts.

**Evasions.** DNS over HTTPS, hard-coded IPs, a local resolver cache. The evidence is CRAFTED.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1219/
- Detection: https://rules.emergingthreats.net/open/ (ET 2060630 TeamViewer RMM Domain in DNS Lookup)

**References.**
- ATT&CK: T1219 https://attack.mitre.org/techniques/T1219/
- CVE: none found — searched: fetch_intel.py T1219, ET Open

### 1091215 — DHCPig spoofed DE:AD client MAC (T1557.003)

**Attack.** DHCPig exhausts the legitimate DHCP server's pool with DISCOVER/REQUEST messages from spoofed client hardware addresses. A rogue DHCP server can then answer the victims and hand out an attacker gateway or DNS. The original pig.py drew the fake MACs from the DE:AD: prefix, and the 2.x rewrite keeps it (commit 8d117166).

**Signal.** A BOOTP request (op 1, htype 1, hlen 6, DHCP magic cookie) whose chaddr starts DE AD.

**Rule logic.** udp 68 -> 67; content |01 01 06| depth 3; |DE AD| offset 28 depth 2; |63 82 53 63| offset 236 depth 4.

**Look-alikes.** A real NIC with a DE:AD: locally administered MAC (rare; it would alert on every DHCP exchange). Lab benign: 3 RFC 2131 clients, 0 alerts.

**Evasions.** A patched MAC prefix (the 2.x --client-mac option), other starvation tools (Yersinia, scapy scripts). The rogue-server half needs a baseline of legitimate servers, which is a Snort GAP.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1557/003/
- Detection: https://github.com/kamorin/DHCPig (commit 8d117166 message: DE:AD: MAC prefix kept from the original tool)

**References.**
- ATT&CK: T1557.003 https://attack.mitre.org/techniques/T1557/003/, T1557 https://attack.mitre.org/techniques/T1557/
- CVE: none found — searched: fetch_intel.py T1557.003, ET Open

### 1091217 — dnschef-style spoofed DNS answer (T1565.002)

**Attack.** dnschef is a DNS proxy that answers with attacker-chosen records (--fakeip), redirecting the victim. It builds every reply with dnslib as DNSHeader(qr=1, aa=1, ra=1) plus one RR with dnslib's default TTL 0. It never adds an OPT record, even when the query carried one.

**Signal.** A reply to an EDNS query that has AA+RA set, exactly one answer, no authority or additional records (the OPT record is dropped), and an A record with TTL 0.

**Rule logic.** Helper sid 1091218 (noalert) sets a flowbit on a query with an OPT record (|00 00 29|, ARCOUNT>0). The alert sid 1091217, from udp 53, requires the flowbit, counts |00 01 00 01 00 00 00 00| at offset 4, QR/AA/RA bits set, and |C0 0C 00 01 00 01 00 00 00 00 00 04|.

**Look-alikes.** dnsmasq answering local names (also AA+RA, TTL 0) does echo OPT, so it stays silent. The lab benign (dnsmasq, same queries) gave 0 alerts. Legacy non-EDNS servers that also answer AA+RA with TTL 0 would alert.

**Evasions.** Queries without EDNS (the Windows stub resolver and glibc without edns0 are NOT covered), --ttl in newer dnschef forks, fake AAAA/MX records.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1565/002/
- Detection: https://github.com/iphelix/dnschef (DNSHeader(qr=1, aa=1, ra=1); dnslib RR ttl=0), https://www.rfc-editor.org/rfc/rfc6891#section-7

**References.**
- ATT&CK: T1565.002 https://attack.mitre.org/techniques/T1565/002/, T1565 https://attack.mitre.org/techniques/T1565/
- CVE: none found — searched: fetch_intel.py T1565.002, ET Open

### 1091219 — SSH on a non-standard port (T1571)

**Attack.** The adversary runs SSH on a port other than 22 (here 2200) to blend in or to get past port-based filtering. The SSH identification string (RFC 4253 section 4.2) is cleartext and does not depend on the port.

**Signal.** The first client payload of a TCP flow to a port other than 22 starts with "SSH-`<version>`-".

**Rule logic.** tcp any -> any !22; flow to_server established; content "SSH-" depth 4; pcre ^SSH-(2.0|1.99|1.x)-.

**Look-alikes.** Legitimate SSH on alternative ports (2222, 830 NETCONF, Git-over-SSH on other ports). Lab benign: the same sessions on 22, 0 alerts.

**Evasions.** SSH tunnelled in TLS (stunnel), obfuscated SSH, or port 22 itself.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1571/
- Detection: https://www.rfc-editor.org/rfc/rfc4253#section-4.2, https://rules.emergingthreats.net/open/ (ET 2023753 protocol-on-non-standard-port pattern)

**References.**
- ATT&CK: T1571 https://attack.mitre.org/techniques/T1571/
- CVE: none found — searched: fetch_intel.py T1571, ET Open

### 1091221 — Nmap NSE User-Agent (T1595.002)

**Attack.** nmap -sV --script vuln runs the NSE vuln scripts against the open services. Its HTTP scripts send requests with the NSE default User-Agent "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)".

**Signal.** An HTTP request User-Agent containing "Nmap Scripting Engine".

**Rule logic.** http; to_server; http_header:field user-agent; content "Nmap Scripting Engine" (fast pattern).

**Look-alikes.** Authorised internal scanning with nmap (a true positive for the technique). Lab benign: browser page views, 0 alerts.

**Evasions.** --script-args http.useragent=..., which 1091222 partly covers.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/002/
- Detection: https://rules.emergingthreats.net/open/ (ET 2009358), https://nmap.org/book/nse-usage.html

**References.**
- ATT&CK: T1595.002 https://attack.mitre.org/techniques/T1595/002/
- CVE: none found — searched: fetch_intel.py T1595.002, ET Open

### 1091222 — Nmap NSE nmaplowercheck probe (T1595.002)

**Attack.** Several NSE http scripts first request /nmaplowercheck`<epoch>` to learn how the server answers a missing page. They do this even when the User-Agent is changed.

**Signal.** A request URI starting "/nmaplowercheck".

**Rule logic.** http; to_server; http_uri; content "/nmaplowercheck" depth 15 nocase.

**Look-alikes.** None expected; only nmap requests this path.

**Evasions.** Scripts that skip the 404 check, a modified nselib.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/002/
- Detection: https://nmap.org/book/nse-usage.html (nselib http 404 identification)

**References.**
- ATT&CK: T1595.002 https://attack.mitre.org/techniques/T1595/002/
- CVE: none found — searched: fetch_intel.py T1595.002, ET Open

### 1091223 — Dirb not-found probe (T1595.003)

**Attack.** Dirb requests one path per word of its wordlist. Before the wordlist, in each scanned directory, it requests /randomfile1 and /frand2 to learn the server's not-found answer. Its default User-Agent is a generic IE6 string, so the rule does not use it.

**Signal.** A request URI ending in "/randomfile1".

**Rule logic.** http; to_server; http_uri; content "/randomfile1" (fast pattern); isdataat:!1,relative.

**Look-alikes.** A real file named randomfile1 (unlikely). Lab benign: 0 alerts.

**Evasions.** Recompiled dirb, other scanners (covered by 1091224).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/
- Detection: https://dirb.sourceforge.net/ (fetched; the probes are observed in the lab capture, not documented on that page), https://rules.emergingthreats.net/open/ (ET 2011914 DirBuster probe pattern)

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/
- CVE: none found — searched: fetch_intel.py T1595.003, ET Open

### 1091224 — Burst of HTTP 404 to one client (T1595.003)

**Attack.** Wordlist scanners (Dirb, GoBuster, DirBuster, ffuf) request thousands of guessed paths. Almost every answer is 404.

**Signal.** More than 50 responses with status 404 to the same client within 10 s.

**Rule logic.** http; to_client; http_stat_code; content "404" depth 3; detection_filter by_dst count 50 / 10 s.

**Look-alikes.** Broken pages with dozens of missing resources, crawlers, and link checkers. The nmap vuln scan also fires (2133 alerts; true recon). Lab benign: 0 alerts.

**Evasions.** Slow scanning (<50 per 10 s), servers that answer 200 or 302 for unknown paths (soft 404), and HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/
- Detection: https://rules.emergingthreats.net/open/ (ET 2011914/2008186 DirBuster rules as the pattern)

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/
- CVE: none found — searched: fetch_intel.py T1595.003, ET Open

### 1091225 — GoBuster User-Agent (T1595.003)

**Attack.** gobuster dir requests one path per word of its wordlist with the default User-Agent "gobuster/`<version>`".

**Signal.** A request User-Agent starting "gobuster/".

**Rule logic.** http; to_server; http_header:field user-agent; content "gobuster/" depth 9 nocase.

**Look-alikes.** None expected outside authorised penetration tests.

**Evasions.** The -a / --useragent / --random-agent options (then only 1091224 fires).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/
- Detection: https://github.com/OJ/gobuster (default user agent)

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/
- CVE: none found — searched: fetch_intel.py T1595.003, ET Open
