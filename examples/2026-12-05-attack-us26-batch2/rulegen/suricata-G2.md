# ATTACK-US26 batch 2 (issue #91), Suricata 7 rule writer G2 — notes

**Result: PARTIAL** — 19 alerting rules (sids 1092201–1092223, plus 2 `flowbits:noalert` helpers, 1092281 and 1092282, in the OpenVPN files) for all 13 techniques of group G2. Every rule printed `RESULT PASS` (final run with the delivered rule files: `evidence/final/summary.txt`) in the skill's `test_rule.sh`: it loads, it fires on its attack traces, it stays silent on 11 benign traces from 10 labs, and provenance and cyberlab verify are OK. Every rule also passed the `--profiles rule-test` re-run (checksum-bad and pcapng copies).

The run is PARTIAL for four reasons:
- The 2 TeamViewer rules rest on **crafted (synthetic)** traces only.
- The Caldera FTP rule replays the ability's own command; the Caldera server and agent were not run.
- The shared `benign-noise` default benign set could not run under the 3-container cap.
- Steps 7 and 9 (`register_test.sh`, PR) were skipped: unattended run, no git changes.

Files are left uncommitted.

- Engine: **Suricata 7.0.17** — `INFO image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51 0b51818c4e0a 7.0.17` (`suricata.sh info`).
- Skill: `suricata-rule-generator` **1.9.0**, run from the DGX writers' clone `~/workspace/montimage-projects/srg-attack-us26-b2` at f0f4c4d. Run mode **unattended**: no push, PR, issue or commit, and no git command on the local checkout.
- Test traces: `cyberlab` 1.8.0, local checkout `~/experiments/attack-us26-b2/cyberlab` at 123cef8, session `suricata-G2`.
- Lab image:
  - `g2suri/tools:1` (sha256:7965b7b9…), built from `lab/suricata/G2/images/tools/Dockerfile`. It is Ubuntu 24.04 by digest with distro nmap 7.94SVN, dirb 2.22, gobuster 3.6, hping3 3.0.0-alpha-2, knockd 0.8, OpenVPN 2.6.19, OpenSSH 9.6p1, dnsmasq 2.91, vsftpd, unbound and scapy 2.5.0. It adds checksum-pinned source of dnscat2 42f8d78, dnschef a395411 and DHCPig 1.6.
  - `g2suri/tools:2` (sha256:db8b7e26…) only pins the `sha3` gem to 1.0.5, which the dnscat2 server needs.
- Host: DGX Spark (`dgx-spark-remote`, Ubuntu 24.04 arm64, Docker 29.2.1). Work dir: `~/experiments/attack-us26-b2/rulegen/suricata-G2/`. Run date: 2026-12-05.

## Fairness statement

- **Given:** the 13 technique ids of group G2 and their one-line metadata from the dataset's Attack_pcaps.csv: technique, tactic, attack sentence, protocol and tool. Nothing else.
- **Looked at:**
  - ATT&CK pages fetched with `fetch_intel.py` in this run: T1048, T1048.003, T1071, T1071.004, T1133, T1205, T1205.001, T1219, T1557, T1557.003, T1565, T1565.002, T1571, T1595, T1595.002 and T1595.003 (saved in `intel/` on the DGX).
  - Tool sources:
    - mitre/stockpile 996ec41: the exfiltration and compress abilities.
    - antirez/hping 3547c76: `sendicmp.c`, `datafiller.c`, `hping2.h`.
    - iagox86/dnscat2 42f8d78: `client/tunnel_drivers/driver_dns.c` and the server.
    - jvinet/knock cb163f1: `knockd.conf`; Ubuntu's `/etc/knockd.conf` is the same.
    - DHCPig: Kali `dhcpig_1.6.orig.tar.gz` `pig.py`, and kamorin/DHCPig master `src/dhcpig/core/packets.py`.
    - iphelix/dnschef a395411: `dnschef.py`.
    - nmap master: `nselib/http.lua`, `nmap-service-probes`.
    - dirb 2.22+dfsg-5 (sources.debian.org): `calculanec.c`, `get_url.c`, `dirb.c`, `global.h`.
    - OJ/gobuster c77583f: `libgobuster/helpers.go`, `http.go`.
    - ntop/nDPI dev: `protocols/teamviewer.c`, `openvpn.c`.
  - Other sources: the TeamViewer KB page "Ports and URLs used by TeamViewer", the OpenBSD sshd_config(5) man page (curl, saved as `intel/sshd_config.html`), and the ET Open suricata-7.0.3 ruleset downloaded fresh in this run (TeamViewer rules read as a public rule set).
- **Not touched:**
  - Nothing under `~/datasets/`, `~/experiments/attack-us26-b2/repro` or any other `~/experiments/attack-us26*/` path apart from this work dir was opened, listed or replayed.
  - No CSE-CIC-IDS2018 data, flow label or per-technique paper table was read.
  - The other writers' dirs (`rulegen/suricata-G1` and the rest) were not opened.
  - The setup notes file was read only for the engine recipe.
  - Two exceptions:
    - The pilot bundle `examples/2026-12-02-attack-us26` (its `rulegen/suricata.md` and one rule file) was read for layout and format only.
    - One rsync of the shared Mac `rules-suricata/` directory to the DGX accidentally copied other groups' rule files. They were linted in a loop by accident, never read, and deleted at once. Only the 13 G2 files were kept.
- Every rule was tested only on traces generated in this run: lab captures from `cyberlab run`, and crafted traces from `cyberlab craft` for TeamViewer.
- Every ATT&CK id on a References line was confirmed by a page fetched in this run.

## Per-technique results

Each rule was tested against 11 benign traces: its own lab's benign trace(s) and the benign traces of every other G2 lab. "Benign alerts" is the total over those traces. All other G2 attack traces were replayed as `--extra` (cross-fire check, below).

| Technique (capture) | Rule ids | Evidence provenance | Attack alerts (trace=alerts) | Benign alerts | Gate | Profiles |
|---|---|---|---|---|---|---|
| T1048.003-Exfiltration_Over_Alternative_Protocol-TCP | 1092201 | lab capture (Caldera ability command run verbatim; Caldera server/agent itself not run), `g2suri-ftp-exfil` | attack.pcap=1 attack-gpg.pcap=1 | 0 (12 traces) | PASS | PASS (2 NOTE) |
| T1048.003-Exfiltration_Over_Alternative_Protocol-ICMP | 1092203 | lab capture (real hping3), `g2suri-icmp-exfil` | attack-text.pcap=9 attack-binary.pcap=10 | 0 (11 traces) | PASS | PASS (4 NOTE) |
| T1071.004-Application_Layer_Protocol-DNS | 1092205 | lab capture (real dnscat2 client + server), `g2suri-dnscat2` | attack-direct.pcap=26 | 0 (11 traces) | PASS | PASS |
| T1071.004-Application_Layer_Protocol-DNS | 1092206 | lab capture (real dnscat2 client + server), `g2suri-dnscat2` | attack-domain.pcap=16 | 0 (11 traces) | PASS | PASS |
| T1133-External_Remote_Services | 1092207 | lab capture (real OpenVPN 2.6.19), `g2suri-openvpn` | attack-udp.pcap=1 attack-udp-tlscrypt.pcap=1 | 0 (11 traces) | PASS | PASS |
| T1133-External_Remote_Services | 1092208 | lab capture (real OpenVPN 2.6.19), `g2suri-openvpn` | attack-tcp.pcap=1 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1205.001-Traffic_Signaling-TCP | 1092209 | lab capture (real knockd/knock 0.8), `g2suri-knock`; look-alike lab `g2suri-web8000` | attack.pcap=4 attack-delay.pcap=1 | 0 (12 traces, incl. web8000 benign-web) | PASS | PASS |
| T1219-Remote_Access_Software-UDP | 1092213 | crafted (synthetic), `g2suri-teamviewer` | attack-udp.pcap=4 | 0 (11 traces) | PASS | PASS |
| T1219-Remote_Access_Software-TCP | 1092212 | crafted (synthetic), `g2suri-teamviewer` | attack-tcp.pcap=3 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1557.003-Adversary-in-the-Middle-DHCP | 1092214 | lab capture (real DHCPig 1.6 + dnsmasq), `g2suri-dhcp` | attack.pcap=71 | 0 (11 traces) | PASS | PASS |
| T1565.002-Data_Manipulation-UDP | 1092215 | lab capture (real dnschef 0.4), `g2suri-dnschef` | attack.pcap=6 | 0 (11 traces) | PASS | PASS |
| T1571-Non-Standard_Port-SSH | 1092216 | lab capture (real OpenSSH), `g2suri-ssh2200` | attack.pcap=1 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1595.002-Active_Scanning-TCP | 1092217 | lab capture (real nmap 7.94SVN), `g2suri-http-scan` | nmap-vuln.pcap=2346 | 0 (11 traces) | PASS | PASS |
| T1595.002-Active_Scanning-TCP | 1092218 | lab capture (real nmap 7.94SVN), `g2suri-http-scan` | nmap-vuln.pcap=1 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1595.003-Active_Scanning-HTTP1 | 1092219 | lab capture (real dirb 2.22), `g2suri-http-scan` | dirb.pcap=2 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1595.003-Active_Scanning-HTTP1 | 1092220 | lab capture (real dirb 2.22), `g2suri-http-scan` | dirb.pcap=941 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1595.003-Active_Scanning-HTTP1 | 1092222 | lab capture (real dirb 2.22), `g2suri-http-scan` | dirb.pcap=928 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1595.003-Active_Scanning-HTTP2 | 1092221 | lab capture (real gobuster 3.6), `g2suri-http-scan` | gobuster.pcap=961 | 0 (11 traces) | PASS | PASS (1 NOTE) |
| T1595.003-Active_Scanning-HTTP2 | 1092223 | lab capture (real gobuster 3.6), `g2suri-http-scan` | gobuster.pcap=927 | 0 (11 traces) | PASS | PASS (1 NOTE) |

Total: **19 alerting rules** across 13 technique files, plus 2 noalert helpers.

**Cross-fire on other G2 attack traces (`--extra`, never gating):**
- 1092222 and 1092223 (404 bursts) also fire on the other wordlist scanner and on nmap-vuln.pcap. This is by design: the signal is behavioural.
- 1092215 fires 6 times on `lookalike-dnsmasq.pcap` (a known look-alike, see Residual risks).
- All other rules: 0 alerts on every other technique's attack traces.

**Profile run timing:** the profile run used the rule files before the final comment and `msg` edits. Rule logic was unchanged except 1092209, which was profiled again.

**Profile NOTEs:** the NOTE lines in `evidence/profiles/*.log` say the same thing. The Docker veth lab captures carry offloaded, uncomputed TCP/UDP checksums. Suricata's default `checksum-checks: auto` may then drop the packets of a short trace, so the verdicts above are with `-k none` (what `suricata.sh replay` uses). Run the evaluation with `-k none`. No profile run FAILed.

**Iterations:**
- 1092207 and 1092208 failed on iteration 1: `dsize:14<>1200` excluded the 14-byte no-HMAC client reset. They passed on iteration 2 with `13<>1200` (TCP `15<>1200`).
- 1092209 went through three designs:
  1. An ordered xbits chain (7000 → 8000 → 9000, `track ip_pair`, expire 5). Its verdict on the same trace changed from run to run (0, 1 or 2 alerts over 6 replays), because Suricata worker threads handle the packets of different flows.
  2. An order-free `detection_filter` burst of SYNs to the three ports. It was deterministic, but fired 26 times on a new look-alike lab, `g2suri-web8000` (ordinary parallel HTTP to services on 8000 and 9000).
  3. The delivered rule counts the knockd host's RST/ACK refusals from those ports. It was the same in 3/3 replays (attack 4, attack-delay 1, benign 0, benign-web 0) and passed test_rule.sh and the profile run (`evidence/profiles/1092209-iter3.log`).

## No-signal list (parts of the scenarios with no rule)

- **T1557.003, the rogue DHCP server ("servidor DHCP") half.** A rogue server's OFFER/ACK looks exactly like the legitimate server's. Telling them apart needs to know which server is authorised, a learned baseline, which the skill classes as a Suricata GAP. Only the DHCPig starvation half has a rule (1092214).
- **T1133, "stolen credentials from an unauthorised device".** The credentials and the device identity sit inside the OpenVPN TLS control channel. 1092207 and 1092208 flag OpenVPN session starts, i.e. use of the remote service, not the theft. This is a policy-level detection: it fires on any legitimate OpenVPN use.
- **T1219, TeamViewer over TCP 443/80 fallback.** No documented framing was found for these transports in the fetched sources, so no rule. 1092212 and 1092213 cover TCP/UDP 5938 only.
- **T1595.002, nmap -sV FourOhFourRequest probe.** It was planned, but nmap never sent it against nginx: GetRequest already identified the service. Dropped, with no rule written.
- No technique was left with no rule at all.

## Exact test commands (on the DGX)

```bash
. ~/experiments/attack-us26-b2/bin/env.sh
cd ~/experiments/attack-us26-b2/rulegen/suricata-G2 && set -a && . ./paths.env && set +a
# traces (one lab at a time; cyberlab session suricata-G2)
eval "$($S/cyberlab_deps.sh acquire --session suricata-G2 --session-file $WORK/cyberlab-session --repo $SRG)"
$CL/cyberlab run labs/<lab> <mode>            # every mode of labs/<lab>/expect.json
$CL/cyberlab craft labs/g2suri-teamviewer attack-tcp.pcap -- --parent tcp:dport=5938 --payloads-file payloads-tcp.txt   # and attack-udp / benign-tcp / benign-udp
$CL/cyberlab verify labs/<lab>
# rules (lint all together, then one test_rule.sh per rule; full lines in run_tests.sh)
$S/suricata.sh lint --rules evidence/lint/all.rules            # PASS lint 21 rule(s) loaded, 0 failed
$S/test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid> --attack labs/<lab>/out/<attack>.pcap ... \
   --benign labs/<each G2 lab>/out/benign*.pcap ... --extra labs/<other labs>/out/<attack>.pcap ... --evidence evidence/tests/<sid>
bash run_tests_final.sh    # all 19 rules, final rule files (evidence of record); summary in evidence/final/summary.txt
# (run_tests.sh = the same with evidence/tests/: iteration-1 logs; *-iter2 logs are the re-runs of 1092207/1092208/1092209)
bash run_profiles.sh       # --profiles rule-test --cyberlab $CL, own-lab traces; evidence/profiles/summary.txt
```

Copies on this side:
- `lab/suricata/G2/run_tests.sh`, `run_tests_final.sh` and `run_profiles.sh`.
- `lab/suricata/G2/rules-tested/` (one file per sid, as tested).
- `lab/suricata/G2/evidence/{final,tests,profiles}/*.log` with their `summary.txt`, and `evidence/lint/all.rules`.
- `lab/suricata/G2/SHA256SUMS`: 32 lab pcaps, each < 1 MB. `nmap-vuln.pcap` (2.1 MB) stays on the DGX; its provenance, generator log and trace document are copied.

The final run (`evidence/final/`) repeated every attack count of the table exactly.

## Residual risks and evasions

- **Lab vs dataset tool versions.** These are today's distro builds; the dataset may have used other versions:
  - nmap 7.94SVN, dirb 2.22, gobuster 3.6 (its UA is `gobuster/3.6`; older gobuster 2.x UAs were not checked).
  - hping3 alpha-2, OpenVPN 2.6.19.
  - dnscat2 at its last commit (2019), run on Ruby 3.2 through a Fixnum/Bignum shim and `sha3` gem 1.0.5. These are server-side only; the client wire format is unchanged.
  - DHCPig 1.6.
- **Unknown attack parameters.** Only the tool name was given. Each rule assumes the tool's default or documented form:
  - The knockd default sequence 7000/8000/9000.
  - dirb and gobuster default User-Agents (1092222/1092223 404 bursts cover a changed UA).
  - dnscat2 with or without `--dns domain` (both covered).
  - hping3 `-E file -d >= 32` at 5 or more echoes a minute.
  - Caldera's unmodified RemoteName.
  - dnschef's default TTL 0.
  - SSH on any port but 22.
- **FPR risk on enterprise benign traffic, highest first:**
  1. 1092207/1092208: any legitimate OpenVPN.
  2. 1092216: any SSH off port 22.
  3. 1092215: dnsmasq local answers carry the same AA+RA+TTL 0 (look-alike trace fires).
  4. 1092203: monitoring tools that ping with custom text payloads.
  5. 1092206: hex-heavy reputation lookups with a matching type byte at 10/min.
  6. 1092222/1092223: link checkers and crawlers producing 404 bursts.
  7. 1092209: port scans or retries hitting closed 7000/8000/9000 within 5 s. It is blind when the knockd host DROPs knocks instead of refusing them (no RST), so the dataset capture may be missed.
  
  The UA, URI and option-fingerprint rules (1092201, 1092205, 1092214, 1092217–1092221) have no known benign look-alike.
- **TeamViewer is synthetic.** 1092212 and 1092213 were never checked against a real TeamViewer client. The UDP layout (marker at offset 11) comes from nDPI alone.
- **Encrypted transports evade every HTTP rule.** HTTPS targets hide the content from 1092217–1092223. DoH/DoT hides dnscat2. FTPS hides the Caldera upload name.
- **Default benign set.** `benign-noise` (Windows keep-alives, TLS retries, CDN burst, DNS, RDP, SMB, internet scan) was not run: it needs about 12 containers and a fixed subnet, over the 3-container cap on the shared DGX. The rules were instead gated on the 11 benign traces of the G2 labs themselves.
- **Capture offload.** Lab captures carry uncomputed checksums, so evaluate with `-k none` (profile NOTEs).

## How the attack works and how the rule detects it

### Rule 1092201 — T1048.003-Exfiltration_Over_Alternative_Protocol-TCP (caldera_ftp_exfil_upload_name)

**Attack.** T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol - the Caldera stockpile ability "Exfil Compressed Archive to FTP Server" (d754878c) uploads the staged archive with curl -T (linux) or FtpWebRequest (windows) under the name {yyyymmddHHMMSS}-exfil-{paw}-{archive name}.

**Signal.** FTP control channel, client to server: a STOR command whose argument is 14 digits, "-exfil-", the agent paw, "-" and the file name; distinctive because the ability hard-codes this RemoteName pattern and no FTP client or backup tool names uploads that way.

**Rule logic.** `alert ftp` on the control channel, `flow:established,to_server`; `content:"STOR "` at depth 5, `content:"-exfil-"` 14 bytes later, and a PCRE anchoring 14 digits, "-exfil-", the paw and a file name; no threshold. Tested result: attack.pcap=1 attack-gpg.pcap=1 on the attack traces, 0 on 12 benign traces.

**Look-alikes.** Any FTP upload (STOR) of a normal file name, including archive backups (lookalike-archive.pcap, silent): only the Caldera RemoteName pattern matches. A user who names a file "20260101120000-exfil-x-y" would match.

**Evasions.** Editing the ability (another RemoteName), FTPS/explicit TLS (AUTH TLS hides the command), SFTP, or the Windows FtpWebRequest variant if it renders the date differently (its yyyymmddhhmmss format still gives 14 digits, so it should match; not traced). The rule does not inspect the data channel.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1048/003/ — ATT&CK T1048.003 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/mitre/stockpile/blob/996ec41cd1c5d1c7cc09e620fc55dabe5aefd9cc/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1048.003 https://attack.mitre.org/techniques/T1048/003/ — confirmed by fetch_intel.py T1048.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092203 — T1048.003-Exfiltration_Over_Alternative_Protocol-ICMP (icmp_echo_nonping_payload_exfil)

**Attack.** T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol - hping3 -1 -E {file} -d {size} sends ICMP echo requests whose data is read from a file (datafiller.c), so a file leaves the network a slice per ping.

**Signal.** ICMP echo request (type 8 code 0) with 32 bytes or more of data that holds none of the fill patterns ping tools use (iputils/BSD byte counter 10..17, Windows "abcdefghijklmnopqrstuvw", zero or 0xff padding), 5 or more from one source within 60 s; distinctive because system ping utilities always fill echo data with these fixed patterns, while file data has none.

**Rule logic.** `alert icmp`, `itype:8; icode:0; dsize:>31`, four negated contents (bytes 10..17, the Windows alphabet, eight 0x00, eight 0xff), `detection_filter:track by_src, count 5, seconds 60`. Tested result: attack-text.pcap=9 attack-binary.pcap=10 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** iputils/BSD ping (counter pattern, silent), Windows ping (alphabet), busybox ping (zero fill, silent), `ping -p ff` (silent). Network monitors that put their own text in echo data (some NMS products) and `ping -p` with other patterns would match after 5 probes a minute.

**Evasions.** hping3 with -d below 32, a slow rate (fewer than 5 echoes per minute per source), data that happens to contain one of the excluded patterns, ICMP types other than echo request (hping3 -C), or exfiltration in echo replies; payload encryption does not evade it.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1048/003/ — ATT&CK T1048.003 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/antirez/hping/blob/3547c7691742c6eaa31f8402e0ccbb81387c1b99/datafiller.c — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1048.003 https://attack.mitre.org/techniques/T1048/003/ — confirmed by fetch_intel.py T1048.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092205 — T1071.004-Application_Layer_Protocol-DNS (dnscat2_wildcard_prefix_query)

**Attack.** T1071.004 Application Layer Protocol: DNS - the dnscat2 client tunnels a command session through DNS queries; started without a domain it sends them straight to the server with the name "dnscat.{hex}".

**Signal.** DNS query name starting with "dnscat." followed by at least 18 hex characters (the 9-byte minimum dnscat2 packet, hex-encoded); distinctive because WILDCARD_PREFIX "dnscat" is hard-coded in client/tunnel_drivers/driver_dns.c and no resolver or application uses it.

**Rule logic.** `alert dns`, `dns.query` buffer, `content:"dnscat."; startswith`, PCRE requiring 18 hex characters after the prefix; no threshold. Tested result: attack-direct.pcap=26 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** None known: "dnscat." is not a public suffix and no resolver library emits it. Benign lookups (benign.pcap) stay silent.

**Evasions.** Running the client with --dns domain={d} (covered by 1092206), a modified WILDCARD_PREFIX in a rebuilt client, or DNS over TCP/HTTPS/TLS (the dns buffer is UDP/TCP DNS only; DoH/DoT is encrypted).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1071/004/ — ATT&CK T1071.004 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/iagox86/dnscat2/blob/42f8d783488836c0e24ff25571684170be0a0cc2/client/tunnel_drivers/driver_dns.c — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1071.004 https://attack.mitre.org/techniques/T1071/004/ — confirmed by fetch_intel.py T1071.004 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092206 — T1071.004-Application_Layer_Protocol-DNS (dnscat2_hex_tunnel_queries)

**Attack.** T1071.004 Application Layer Protocol: DNS - with --dns domain={d} the dnscat2 client hex-encodes each tunnel packet into labels of up to 60 characters under the attacker's domain and polls the server with TXT, CNAME or MX queries.

**Signal.** DNS query whose first label is 18 to 60 lowercase hex characters with a dnscat2 message type (00 SYN, 01 MSG, 02 FIN, 03 ENC or ff PING) in hex characters 5-6, 10 or more from one source within 60 s; distinctive because dnscat2 writes packet_id (2 bytes), type (1 byte) and session id (2 bytes) in clear hex at the start of every query, and resolvers seldom see bursts of all-hex labels with that type byte.

**Rule logic.** `alert dns`, `dns.query` buffer, PCRE: first label 18-60 lowercase hex with a dnscat2 type byte (00, 01, 02, 03, ff) at hex positions 5-6, more all-hex labels, then the domain; `detection_filter:track by_src, count 10, seconds 60`. Tested result: attack-domain.pcap=16 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Hex-named lookups (CDN object names, telemetry GUIDs, antivirus reputation lookups such as hash-in-DNS services): benign.pcap includes hex CDN and telemetry names and stays silent because their hex positions 5-6 are not a dnscat2 type, but an antivirus that looks up many hex hashes per minute could reach 10 matches. Uppercase or base32 names never match.

**Evasions.** A slower poll (fewer than 10 queries a minute per source; dnscat2 polls about once a second by default), a rebuilt client with another encoding, or DNS over HTTPS/TLS. Queries forwarded by an internal resolver are seen from the resolver, which still counts by_src.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1071/004/ — ATT&CK T1071.004 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/iagox86/dnscat2/blob/42f8d783488836c0e24ff25571684170be0a0cc2/client/tunnel_drivers/driver_dns.c — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1071.004 https://attack.mitre.org/techniques/T1071/004/ — confirmed by fetch_intel.py T1071.004 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092207 — T1133-External_Remote_Services (openvpn_udp_session_start)

**Attack.** T1133 External Remote Services - the adversary connects an unauthorised device to the organisation's OpenVPN service with stolen credentials; on the wire this is an ordinary OpenVPN client session start.

**Signal.** UDP: the first byte of a client datagram is 0x38 (P_CONTROL_HARD_RESET_CLIENT_V2, key id 0) and the server answers with 0x40 (P_CONTROL_HARD_RESET_SERVER_V2), both under 1200 bytes; distinctive because this opcode pair opens every OpenVPN 2.x TLS session and is cleartext even with tls-auth or tls-crypt. It shows VPN use, not that the credentials were stolen.

**Rule logic.** Helper sid 1092281 (`flow:to_server; dsize:13<>1200; content:"|38|"; depth:1`) sets flowbit g2.ovpn.udp.reset without alerting; sid 1092207 alerts on the reply (`flow:to_client; dsize:13<>1200; content:"|40|"; depth:1; flowbits:isset`). Tested result: attack-udp.pcap=1 attack-udp-tlscrypt.pcap=1 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Any legitimate OpenVPN use, including staff VPN on a corporate server: the rule cannot tell stolen credentials from real ones or an unauthorised device from a managed one. Other UDP protocols whose first client byte is 0x38 and reply byte 0x40 are rare: QUIC always has the 0x40 bit set in the client byte, so it cannot match the 0x38 half. benign.pcap (random UDP, TLS on 1194) stays silent.

**Evasions.** tls-crypt-v2 (P_CONTROL_HARD_RESET_CLIENT_V3, 0x50, not covered), a non-zero key id on reconnect, OpenVPN inside another tunnel, WireGuard/IPsec/SSL VPNs. tls-crypt (tested) and tls-auth leave the opcode byte in clear, so they do not evade it.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1133/ — ATT&CK T1133 technique page (fetched with fetch_intel.py)
- Attack: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/openvpn.c — tool source / vendor documentation describing the behaviour
- Detection: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/openvpn.c — nDPI dissector logic for this protocol

**References.**
- ATT&CK: T1133 https://attack.mitre.org/techniques/T1133/ — confirmed by fetch_intel.py T1133 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092208 — T1133-External_Remote_Services (openvpn_tcp_session_start)

**Attack.** T1133 External Remote Services - the adversary connects an unauthorised device to the organisation's OpenVPN service over TCP with stolen credentials; on the wire this is an ordinary OpenVPN client session start.

**Signal.** TCP: early in the connection (under 300 bytes each way) the client segment carries a 2-byte length (high byte 0) then opcode 0x38 (P_CONTROL_HARD_RESET_CLIENT_V2) and the server answers length then 0x40 (P_CONTROL_HARD_RESET_SERVER_V2); distinctive because OpenVPN frames every TCP packet with this length prefix and opens every session with this opcode pair. It shows VPN use, not that the credentials were stolen.

**Rule logic.** Helper sid 1092282 (`flow:established,to_server; stream_size:client,<,300; dsize:15<>1200`; length high byte 0x00 at offset 0, opcode 0x38 at offset 2) sets flowbit g2.ovpn.tcp.reset; sid 1092208 alerts on the server segment (`stream_size:server,<,300`, 0x00 at 0, 0x40 at offset 2, `flowbits:isset`). Tested result: attack-tcp.pcap=1 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Legitimate OpenVPN over TCP (often on 443), same limit as 1092207. Other TCP protocols with these two bytes in the first segment of both sides are unlikely; TLS on the same port starts with 0x16 and does not match (benign.pcap).

**Evasions.** tls-crypt-v2 (opcode 0x50), OpenVPN carried in an HTTP proxy CONNECT (prefix shifts), port-sharing setups behind a TLS front, other VPN products.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1133/ — ATT&CK T1133 technique page (fetched with fetch_intel.py)
- Attack: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/openvpn.c — tool source / vendor documentation describing the behaviour
- Detection: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/openvpn.c — nDPI dissector logic for this protocol

**References.**
- ATT&CK: T1133 https://attack.mitre.org/techniques/T1133/ — confirmed by fetch_intel.py T1133 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092209 — T1205.001-Traffic_Signaling-TCP (knockd_default_open_sequence)

**Attack.** T1205.001 Port Knocking - knockd keeps a port (ssh by default) closed until a client sends TCP SYNs to a secret port sequence within seq_timeout; the shipped knockd.conf opens ssh on 7000, 8000, 9000 within 5 s.

**Signal.** TCP RST/ACK from the knockd default ports 7000, 8000 and 9000 back to one client, three or more within 5 s; distinctive because each knock is a bare SYN to a closed port, which the knockd host refuses with RST/ACK, and a burst of refusals from exactly that port set inside seq_timeout is the knock itself (the shipped knockd.conf opens ssh on 7000,8000,9000 and closes it on 9000,8000,7000), while clients of a real service on one of these ports get SYN/ACK, not RST.

**Rule logic.** `alert tcp any [7000,8000,9000] -> any any`, `flow:to_client; flags:RA` (the refusal the knockd host sends for each knock SYN), `detection_filter:track by_dst, count 2, seconds 5`: alerts from the third refusal to one client in 5 s. The order of the knocks is not checked; an ordered xbits chain was not deterministic under Suricata's worker threads. Tested result: attack.pcap=4 attack-delay.pcap=1 on the attack traces, 0 on 12 benign traces.

**Look-alikes.** A port scan that hits 7000, 8000 and 9000 closed within 5 s, or a client retrying a closed port three times in 5 s. Real services on these ports answer SYN/ACK and do not match: g2suri-web8000 benign-web.pcap (parallel HTTP to 8000/9000) and benign.pcap stay silent.

**Evasions.** A knockd host whose firewall DROPs the knock packets instead of refusing them: no RST is sent and this rule is blind. Also any non-default knock sequence (the attacker edits knockd.conf), UDP knocks, or more than 5 s between knocks.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1205/001/ — ATT&CK T1205.001 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/jvinet/knock/blob/cb163f1509f57698c40a1bd8d1d6891af608a18b/knockd.conf — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1205.001 https://attack.mitre.org/techniques/T1205/001/ — confirmed by fetch_intel.py T1205.001 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092213 — T1219-Remote_Access_Software-UDP (teamviewer_udp_5938_magic)

**Attack.** T1219 Remote Access Tools - the adversary uses TeamViewer as an alternate command channel; TeamViewer also talks UDP on port 5938 to its routers and peers.

**Signal.** UDP to or from port 5938 with more than 13 bytes and the TeamViewer magic 0x17 0x24 at payload bytes 11-12; distinctive because nDPI identifies TeamViewer UDP by exactly this layout on port 5938, and other UDP services do not use that port.

**Rule logic.** `alert udp any any <> any 5938`, `dsize:>13; content:"|17 24|"; offset:11; depth:2`; no threshold. Tested result: attack-udp.pcap=4 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Legitimate TeamViewer UDP (same limit as 1092212). benign-udp.pcap (random bytes on 5938) stays silent.

**Evasions.** TCP-only sessions, ports other than 5938, a protocol change moving the marker. The UDP layout comes from nDPI only and was tested on synthetic traces, not real TeamViewer traffic.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1219/ — ATT&CK T1219 technique page (fetched with fetch_intel.py)
- Attack: https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/ — tool source / vendor documentation describing the behaviour
- Detection: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/teamviewer.c — nDPI dissector logic for this protocol

**References.**
- ATT&CK: T1219 https://attack.mitre.org/techniques/T1219/ — confirmed by fetch_intel.py T1219 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092212 — T1219-Remote_Access_Software-TCP (teamviewer_tcp_5938_magic)

**Attack.** T1219 Remote Access Tools - the adversary installs TeamViewer as an alternate command channel; the client keeps an outbound TCP connection to TeamViewer servers on port 5938 (its preferred port).

**Signal.** TCP to port 5938, client to server, payload starting with the TeamViewer magic 0x17 0x24 (keep-alive 17 24 1B 00 00 and command packets); distinctive because port 5938 is TeamViewer's registered port and nDPI and ET identify the protocol by this magic.

**Rule logic.** `alert tcp any any -> any 5938`, `flow:established,to_server; dsize:>2; content:"|17 24|"; depth:2`; no threshold. Tested result: attack-tcp.pcap=3 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** TeamViewer used legitimately (helpdesk), which this rule cannot tell from adversary use. Non-TeamViewer services on 5938 are rare. benign-tcp.pcap (TLS) stays silent.

**Evasions.** TeamViewer falling back to TCP 443 or 80 when 5938 is blocked (vendor documentation), which this rule does not cover; another remote-access tool (AnyDesk, etc.).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1219/ — ATT&CK T1219 technique page (fetched with fetch_intel.py)
- Attack: https://www.teamviewer.com/en-us/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/ — tool source / vendor documentation describing the behaviour
- Detection: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/teamviewer.c — nDPI dissector logic for this protocol

**References.**
- ATT&CK: T1219 https://attack.mitre.org/techniques/T1219/ — confirmed by fetch_intel.py T1219 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092214 — T1557.003-Adversary-in-the-Middle-DHCP (dhcpig_discover_fingerprint)

**Attack.** T1557.003 DHCP Spoofing - DHCPig floods the segment with DHCPDISCOVERs from random client MACs to exhaust the DHCP pool, so a rogue DHCP server the adversary runs can answer the victims next.

**Signal.** DHCPDISCOVER (UDP 68 to 67) whose options are, in order, message type 1, the parameter request list 1,121,3,6,15,119,252,95,44,46, max size 1500, client id and lease time 10000 followed by an 8-character hostname; distinctive because pig.py hard-codes exactly this option list (a macOS request list plus a lease time of 10000 s that real clients do not send in a DISCOVER).

**Rule logic.** `alert udp any 68 -> any 67`, `dsize:>260`, one content anchored at UDP payload offset 236 (magic cookie, message type 1, the 10-entry request list, max size 1500, client-id header) and a second content 6 bytes later (lease time 10000, hostname length 8); no threshold. Tested result: attack.pcap=71 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** A macOS client sends the same request list but not option 51 = 10000 and not in this order with max size 1500 (dhclient and udhcpc in benign.pcap stay silent). DHCPig 2.x (kamorin/DHCPig packets.py) keeps the same option list, so it also matches.

**Evasions.** Other starvation tools (Yersinia, scapy scripts, dhcpstarv), a DHCPig run with --fuzz (-f), DHCPv6 mode (-6). The rogue DHCP server half of the scenario is not detected (see no-signal list).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1557/003/ — ATT&CK T1557.003 technique page (fetched with fetch_intel.py)
- Attack: https://http.kali.org/kali/pool/main/d/dhcpig/dhcpig_1.6.orig.tar.gz — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1557.003 https://attack.mitre.org/techniques/T1557/003/ — confirmed by fetch_intel.py T1557.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092215 — T1565.002-Data_Manipulation-UDP (dnschef_spoofed_answer_ttl0)

**Attack.** T1565.002 Transmitted Data Manipulation - dnschef answers the victim's DNS queries for chosen names with an attacker-chosen address, redirecting the victim to a malicious host.

**Signal.** DNS response over UDP from port 53 with QR, AA and RA all set, at least one answer, and the first answer record (name pointer c0 0c) carrying TTL 0; distinctive because dnschef builds DNSHeader(qr=1, aa=1, ra=1) and passes no ttl to dnslib's RR(), which defaults to 0, while recursive resolvers clear AA and authoritative servers send non-zero TTLs.

**Rule logic.** `alert udp any 53 -> any any`, byte_test on QR (0x80) and AA (0x04) in byte 2, RA (0x80) in byte 3, ANCOUNT > 0, then `content:"|c0 0c|"` and type-agnostic `|00 01 00 00 00 00|` (class IN, TTL 0) right after the answer type; no threshold. Tested result: attack.pcap=6 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** dnsmasq answering from --address or /etc/hosts (local-ttl defaults to 0) gives the same AA+RA+TTL 0 answer: lookalike-dnsmasq.pcap fires 6 alerts (known false positive on home routers and lab DNS). Unbound local-data (benign.pcap) and normal recursive answers (AA clear) stay silent.

**Evasions.** dnschef run with a patched TTL, other spoofing tools (ettercap dns_spoof, bettercap, responder) that set TTLs, answers over TCP, spoofed answers whose first record is not compressed to c0 0c.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1565/002/ — ATT&CK T1565.002 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/iphelix/dnschef/blob/a395411ae1f5c262d0b80d06a45a445f696f3243/dnschef.py — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1565.002 https://attack.mitre.org/techniques/T1565/002/ — confirmed by fetch_intel.py T1565.002 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092216 — T1571-Non-Standard_Port-SSH (ssh_on_nonstandard_port)

**Attack.** T1571 Non-Standard Port - the adversary runs sshd on another port (here 2200) and connects to it, so port-based policy and monitoring that watch tcp/22 miss the remote shell.

**Signal.** Suricata's SSH parser recognises an SSH-2.0 session (banner exchange) on a TCP destination port other than 22, client to server; distinctive because SSH is detected from the protocol itself, so only a server deliberately moved off 22 matches.

**Rule logic.** `alert ssh any any -> any !22`, `flow:established,to_server; ssh.proto; content:"2.0"`; `threshold:type limit, track by_src, count 1, seconds 300`. Tested result: attack.pcap=1 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Legitimate SSH on other ports (2222 on NAS boxes, Git servers on 7999, bastions on 443). The rule flags them all; there is no way to tell intent. benign.pcap (port 22) stays silent.

**Evasions.** Wrapping SSH in TLS or HTTP (stunnel, websockets), SSH over port 22 itself, or other protocols on non-standard ports (only SSH is covered here).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1571/ — ATT&CK T1571 technique page (fetched with fetch_intel.py)
- Attack: https://man.openbsd.org/sshd_config — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1571 https://attack.mitre.org/techniques/T1571/ — confirmed by fetch_intel.py T1571 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092217 — T1595.002-Active_Scanning-TCP (nmap_nse_user_agent)

**Attack.** T1595.002 Vulnerability Scanning - nmap --script vuln (with -sV) runs the NSE vulnerability scripts, which fire hundreds of HTTP probes for known vulnerable paths and products at each web port.

**Signal.** HTTP request, client to server, whose User-Agent contains "Nmap Scripting Engine"; distinctive because nselib/http.lua sets USER_AGENT to "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" for every NSE HTTP request unless http.useragent is overridden.

**Rule logic.** `alert http`, `flow:established,to_server; http.user_agent; content:"Nmap Scripting Engine"`; no threshold. Tested result: nmap-vuln.pcap=2346 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Legitimate scanning by the organisation's own staff with nmap scripts (same signal).

**Evasions.** `--script-args http.useragent={string}`, scans over HTTPS (TLS hides the header; nmap probes TLS ports too), and non-HTTP vulnerability scripts (SMB, SSL) which carry no User-Agent; 1092218 still catches the 404 probe URI when only the UA is changed.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/002/ — ATT&CK T1595.002 technique page (fetched with fetch_intel.py)
- Attack: https://raw.githubusercontent.com/nmap/nmap/master/nselib/http.lua — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.002 https://attack.mitre.org/techniques/T1595/002/ — confirmed by fetch_intel.py T1595.002 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092218 — T1595.002-Active_Scanning-TCP (nmap_nse_404_probe_uri)

**Attack.** T1595.002 Vulnerability Scanning - before its web vulnerability checks, nmap NSE learns how the server answers a missing page by requesting /nmaplowercheck{time} and /NmapUpperCheck{time} (http.lua identify_404).

**Signal.** HTTP request URI containing "/nmaplowercheck" or "/NmapUpperCheck" followed by a Unix timestamp; distinctive because identify_404 hard-codes these names, and they survive a changed User-Agent.

**Rule logic.** `alert http`, `flow:established,to_server; http.uri; content:"map"`, PCRE `/\/(?:nmaplowercheck|NmapUpperCheck)\d{9,}/`; no threshold. Tested result: nmap-vuln.pcap=1 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** None known outside nmap.

**Evasions.** HTTPS targets, scripts that do not call identify_404, a modified http.lua.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/002/ — ATT&CK T1595.002 technique page (fetched with fetch_intel.py)
- Attack: https://raw.githubusercontent.com/nmap/nmap/master/nselib/http.lua — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.002 https://attack.mitre.org/techniques/T1595/002/ — confirmed by fetch_intel.py T1595.002 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092219 — T1595.003-Active_Scanning-HTTP1 (dirb_nec_probe_uri)

**Attack.** T1595.003 Wordlist Scanning - dirb requests every word of a wordlist under the target URL to find hidden content; before each directory and extension it calibrates "not found" by requesting randomfile1{ext} and frand2{ext} (calculanec.c).

**Signal.** HTTP request URI whose last path element is "randomfile1" or "frand2" (optionally with an extension); distinctive because dirb hard-codes these two names for its NEC calibration and they are not real resources.

**Rule logic.** `alert http`, `flow:established,to_server; http.uri; content:"rand"`, PCRE for a last path element "randomfile1" or "frand2" with an optional extension; no threshold. Tested result: dirb.pcap=2 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** None known: these names are dirb's fixed calibration strings.

**Evasions.** HTTPS targets, dirb built with other NEC names, other wordlist scanners (ffuf, wfuzz, feroxbuster).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/ — ATT&CK T1595.003 technique page (fetched with fetch_intel.py)
- Attack: https://sources.debian.org/data/main/d/dirb/2.22+dfsg-5/src/calculanec.c — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/ — confirmed by fetch_intel.py T1595.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092220 — T1595.003-Active_Scanning-HTTP1 (dirb_default_user_agent_burst)

**Attack.** T1595.003 Wordlist Scanning - dirb sends one HTTP request per wordlist entry with its built-in User-Agent (global.h AGENT_STRING) unless -a is given.

**Signal.** HTTP User-Agent exactly "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)" (50 bytes, no SV1/.NET suffix), 20 or more requests from one source within 10 s; distinctive because this truncated IE6 string is dirb's default and real IE6 browsers append tokens and never request 2 pages a second for 10 s.

**Rule logic.** `alert http`, `flow:established,to_server; http.user_agent; content:"Mozilla/4.0 (compatible|3b| MSIE 6.0|3b| Windows NT 5.1)"; bsize:50`, `detection_filter:track by_src, count 20, seconds 10`. Tested result: dirb.pcap=941 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** Old bots and scrapers that send this exact truncated IE6 string at high rate; real IE6 users add tokens (SV1, .NET CLR) and browse slowly.

**Evasions.** `dirb -a {agent}`, a slow scan (`-z` delay) under 20 requests per 10 s, HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/ — ATT&CK T1595.003 technique page (fetched with fetch_intel.py)
- Attack: https://sources.debian.org/data/main/d/dirb/2.22+dfsg-5/src/global.h — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/ — confirmed by fetch_intel.py T1595.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092222 — T1595.003-Active_Scanning-HTTP1 (http_404_burst_dirb)

**Attack.** T1595.003 Wordlist Scanning - DIRB requests one path per wordlist word; almost all of them do not exist, so the server answers with a stream of 404 Not Found responses to one client.

**Signal.** HTTP responses, server to client, with status 404, 30 or more to the same client within 10 s; distinctive because browsing users hit a few missing files (favicon, stale links), not dozens a second, whatever User-Agent the scanner sends.

**Rule logic.** `alert http`, `flow:established,to_client; http.stat_code; content:"404"`, `detection_filter:track by_dst, count 30, seconds 10` (by_dst = the client in the response direction). Tested result: dirb.pcap=928 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** A broken page that references many missing assets, a crawler or link checker, and any other wordlist or vulnerability scanner (it also fires on the gobuster and nmap traces: by design, the signal is the behaviour). benign.pcap (6 404s) stays silent.

**Evasions.** Slow scans (under 30 misses per 10 s), servers that answer 200/302 for missing paths (wildcard responses), HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/ — ATT&CK T1595.003 technique page (fetched with fetch_intel.py)
- Attack: https://sources.debian.org/data/main/d/dirb/2.22+dfsg-5/src/calculanec.c — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/ — confirmed by fetch_intel.py T1595.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092221 — T1595.003-Active_Scanning-HTTP2 (gobuster_default_user_agent)

**Attack.** T1595.003 Wordlist Scanning - gobuster dir requests every wordlist word under the target URL from many goroutines and reports what exists.

**Signal.** HTTP User-Agent starting with "gobuster/" (gobuster/{version}); distinctive because libgobuster DefaultUserAgent() returns fmt.Sprintf("gobuster/%s", VERSION) for every request unless -a or --random-agent is used.

**Rule logic.** `alert http`, `flow:established,to_server; http.user_agent; content:"gobuster/"; startswith`; no threshold. Tested result: gobuster.pcap=961 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** None known outside gobuster.

**Evasions.** `-a {agent}` or `--random-agent`, HTTPS targets, older gobuster versions with a different default UA (not checked), other scanners.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/ — ATT&CK T1595.003 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/OJ/gobuster/blob/c77583fbb8824058d74d38240896eff610683c8e/libgobuster/helpers.go — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/ — confirmed by fetch_intel.py T1595.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)

### Rule 1092223 — T1595.003-Active_Scanning-HTTP2 (http_404_burst_gobuster)

**Attack.** T1595.003 Wordlist Scanning - gobuster requests one path per wordlist word; almost all of them do not exist, so the server answers with a stream of 404 Not Found responses to one client.

**Signal.** HTTP responses, server to client, with status 404, 30 or more to the same client within 10 s; distinctive because browsing users hit a few missing files (favicon, stale links), not dozens a second, whatever User-Agent the scanner sends.

**Rule logic.** `alert http`, `flow:established,to_client; http.stat_code; content:"404"`, `detection_filter:track by_dst, count 30, seconds 10` (by_dst = the client in the response direction). Tested result: gobuster.pcap=927 on the attack traces, 0 on 11 benign traces.

**Look-alikes.** A broken page that references many missing assets, a crawler or link checker, and any other wordlist or vulnerability scanner (it also fires on the dirb and nmap traces: by design, the signal is the behaviour). benign.pcap (6 404s) stays silent.

**Evasions.** Slow scans (under 30 misses per 10 s), servers that answer 200/302 for missing paths (wildcard responses), HTTPS.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/ — ATT&CK T1595.003 technique page (fetched with fetch_intel.py)
- Attack: https://github.com/OJ/gobuster/blob/c77583fbb8824058d74d38240896eff610683c8e/libgobuster/helpers.go — tool source / vendor documentation describing the behaviour
- Detection: none found — searched: ET Open suricata-7.0.3 (fetched), nDPI protocol dissectors, the tool repositories

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/ — confirmed by fetch_intel.py T1595.003 in this run
- CVE: none found — searched: the tool sources and ATT&CK page (abuse of a tool or protocol, no vulnerability)
