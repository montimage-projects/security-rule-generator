# ATT&CK Enterprise network attack PCAPNG dataset (NetworkEnterprise-US26): batch 2, 21 techniques written blind on the DGX

Issue [#91](https://github.com/montimage-projects/security-rule-generator/issues/91), second batch after the 6-pcap pilot
(`examples/2026-12-02-attack-us26/`, PR #104). The three generator skills (`mmt-rule-generator`,
`snort-rule-generator`, `suricata-rule-generator`) wrote rules for **21 ATT&CK techniques (41 dataset captures)**. Each
writer worked blind, from the technique id and the one-line metadata of each capture. Every build, lab capture and replay ran
on the DGX (`dgx-spark`, Ubuntu 24.04, **arm64**).

**Result: PARTIAL.** The rules are written and lab-tested. They load together cleanly, and their false positives are measured
on the pilot's CSE-CIC-IDS2018 benign subset. **Detection on the dataset cannot be scored yet.** The published archive is
unchanged since the pilot and still ships only 6 of its 110 pcaps (section 1). None of the 41 batch-2 captures is among the
6, so the detection columns of the per-technique table (section 4) stay empty until the authors publish the missing
captures. Everything needed to score them is in place: the rules, the arm64 harness (shown to reproduce the pilot, section
3) and the scorer.

| | MMT-Security 1.2.20 | Snort 3.7.3.0 | Suricata 7.0.17 |
|---|---:|---:|---:|
| Alerting rules (helpers not counted) | 40 (ids 320–371) | 47 (+6 flowbits helpers) | 56 (+5 helpers) |
| Captures with at least one rule, of 41 | 37 | 39 | 40 |
| Benign FPR per flow (CSE-CIC-IDS2018 subset, 4,259,831 flows) | 0.0000167 | 0.000167 | 0.00928 |
| FP flows / raw alerts / distinct sids on the subset | 71 / 430 / 5 | 711 / 2,712 / 2 | 39,522 / 48,748 / 13 |

For scale, the paper reports a per-flow FPR of 4.31% (RS1, Talos) to 12.04% (RS6) on the full 78.7M-flow benign set
(Table 5). The pilot's ET Open re-runs on this same subset gave 13.5% (default) and 37.6% (max). Two caveats: a subset
FPR is not the full-set FPR, and **FTTAR and GM need true positives, so neither can be computed until the batch-2 pcaps
exist**. Most of Suricata's FPR comes from two MS17-010 rules firing on Internet SMB probes that the benign set labels as
benign (section 6).

## How the attack works and how the rule detects it

_Condensed from the rule headers and the writers' notes in rulegen/*.md, which have the full per-engine text, lab
counts and sources. Written after the replays; no rule changed. The batch-2 captures are not published, so nothing
here is scored on the dataset; false positives on the benign subset are in section 6._

### Rules 320, 321, 1091101, 1091102, 1092101, 1092102 and 1092103 — T1498.001 Direct Network Flood (UDP floods: hping3/Caldera, LOIC; Snort's T1498.001-Network_Denial_of_Service-UDP2 file points to 1091102)

**Attack.** The attacker sends UDP datagrams to one victim port as fast as it can, to fill the victim's link or the
service's input queue. hping3 in UDP mode (also driven by Caldera) sends empty datagrams by default; LOIC's UDP mode
repeats its configurable message, by default "U dun goofed". The second LOIC capture uses the same tool and signal.

**Signal.** UDP, attacker to victim. hping3: hundreds of one-way datagrams per second from one source to one (address,
port), with zero payload. LOIC: the ASCII payload "U dun goofed" (Suricata keys on LOIC's "Low Orbit Ion Cannon"
string). Distinctive because real UDP services (DNS, NTP, QUIC, VoIP) carry a payload and are two-way, and no protocol
carries LOIC's taunt string.

**Rule logic.** MMT 320: at least 300 UDP datagrams per (source, destination, port) in one 1 s bucket; 321: payload
contains "U dun goofed", one alert per datagram. Snort 1091101: `dsize:0` UDP, detection_filter by source, 200 in 1 s;
1091102: content "U dun goofed", more than 3 in 5 s from one source, and it also covers the UDP2 capture (that file holds
no rule, to avoid a duplicate sid). Suricata 1092101: 150 UDP datagrams in 2 s to one destination; 1092102 and 1092103
(one per LOIC capture): the LOIC signature string in the UDP payload.

**Look-alikes.** Bulk UDP such as RDP over UDP, video or game traffic can pass 300/s: MMT 320 fired on 2 benign RDP-UDP
flows of the CSE-CIC-IDS2018 subset (section 6). Empty datagrams are rare in normal traffic. The LOIC string rules
have no benign look-alike.

**Evasions.** A flood with a payload evades Snort 1091101; a flood spread over many sources, or kept under the
thresholds, evades the rate rules; a non-default LOIC message evades 321, 1091102 and 1092102/1092103. LOIC itself was
reproduced by an emulator of its documented wire behaviour, not the Windows tool.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/001/ — direct network flood; flooding tools like hping3
- Attack: https://github.com/antirez/hping — hping3 UDP mode, default data size 0
- Attack: https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs — LOIC default message "U dun goofed"
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/ — ET DOS LOIC rules key on LOIC's other default strings

**References.**
- ATT&CK: T1498.001 https://attack.mitre.org/techniques/T1498/001/ — Network Denial of Service: Direct Network Flood
- CAPEC: CAPEC-125 https://capec.mitre.org/data/definitions/125.html — Flooding
- CVE: none found — searched: cve.org, the rule writers' notes (a flood exploits no vulnerability)

### Rules 322, 323, 324, 1091110, 1091111, 1091112, 1092104, 1092105 and 1092106 — T1498.002 Reflection Amplification (DNS with dnsdrdos, Fraggle/Chargen and Smurf/ICMP with hping3)

**Attack.** The attacker spoofs the victim's address as the source of requests sent to third parties, whose larger or
more numerous answers then hit the victim. dnsdrdos sends spoofed DNS queries for "google.com" to open resolvers.
Fraggle sends UDP to the Chargen (19) or Echo (7) port of a broadcast address; Smurf sends ICMP echo requests to a
broadcast address, so every host on the subnet answers the victim.

**Signal.** DNS: UDP queries to port 53 with dnsdrdos's fixed shape (one 28-byte A question, IP TTL 64, UDP checksum
0) at flood rate from one spoofed source. Fraggle: UDP to port 19 or 7 sent to a broadcast address, or a high rate of
UDP to port 19. Smurf: ICMP echo requests sent to a broadcast address, or a high rate of empty echo requests.
Distinctive because real resolvers compute UDP checksums, add EDNS and vary names, Chargen and Echo are obsolete, and
normal pings are unicast and carry a payload.

**Rule logic.** MMT 322: DNS query, qdcount 1, UDP checksum 0, TTL 64, at least 300 per spoofed source in 1 s; 323:
UDP to port 19 or 7 with an Ethernet broadcast or x.x.x.255 destination; 324: ICMP type 8 to the same broadcast
destinations. Snort 1091112: `dsize:28` query with the google.com A question at offset 12, over 50/s from one source;
1091110: UDP to port 19 above 100/s per destination; 1091111: ICMP echo request with `dsize:0` above 300/s per
destination. Suricata 1092104: DNS responses (source port 53) flooding one destination; 1092105: UDP to port 19 by
destination; 1092106: ICMP echo requests by destination (detection_filter in each).

**Look-alikes.** A busy internal resolver answers many queries: Suricata 1092104 fired on 3,542 benign flows of
resolver answers between private hosts (section 6), a genuine false positive whose threshold is too low. Chargen and
broadcast pings have almost no benign use.

**Evasions.** A DNS reflection tool that computes checksums, adds EDNS or varies the name evades 322 and 1091112. The
MMT and Snort Smurf and Fraggle rules see the request side; a capture taken at the victim that only holds the reflected
replies is missed by 323/324, and Suricata 1092106 keys on echo requests, not the echo replies a victim receives.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1498/002/ — reflection amplification
- Attack: https://github.com/nullsecuritynet/tools/blob/master/dos/dnsdrdos/release/dnsdrdos.c — dnsdrdos: TTL 64, UDP checksum 0, one A question
- Attack: https://www.rfc-editor.org/rfc/rfc864 — the Chargen service Fraggle abuses
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/ — GPL SCAN Broadscan Smurf Scanner (sid 2100478)

**References.**
- ATT&CK: T1498.002 https://attack.mitre.org/techniques/T1498/002/ — Network Denial of Service: Reflection Amplification
- CAPEC: CAPEC-490 https://capec.mitre.org/data/definitions/490.html — Amplification
- CVE: none found — searched: cve.org, the rule writers' notes (reflection abuses normal services, no vulnerability)

### Rules 325, 326, 1091120, 1091121, 1092107, 1092108 and 1092109 — T1499.001 OS Exhaustion Flood (SYN floods with Metasploit and hping3, LAND attack; Snort's T1499.001-Endpoint_Denial_of_Service-TCP3 file points to 1091120)

**Attack.** A SYN flood sends many TCP SYNs, often from spoofed sources, and never completes the handshake, so the
victim's half-open connection table fills. Metasploit's `auxiliary/dos/tcp/synflood` randomizes source, TTL and
window; hping3 -S sends window-512 SYNs without options. A LAND attack sends a SYN whose source address and port equal
the destination's, so the victim answers itself.

**Signal.** TCP, to the victim: bare SYNs at hundreds per second to one (address, port), with no TCP options (data
offset 5), window 512 (hping3) or a small window with TTL 128 or more (Metasploit). LAND: source IP equals destination
IP (and port equals port). Distinctive because real clients send SYNs with MSS, SACK and window-scale options and do
not open hundreds of connections per second to one port; no real packet has identical endpoints.

**Rule logic.** MMT 325: at least 200 option-less SYNs per (destination, port) in 1 s, keyed on the destination so a
random-source flood still adds up; 326: one SYN with source equal to destination, address and port. Snort 1091120:
pure SYN, window 512, above 300/s per destination, which also fires on hping3's LAND SYNs (the TCP3 file holds no rule:
Snort text rules cannot compare source and destination; the decoder rule 116:151 flags same src/dst IP); 1091121: pure
SYN, window 4096 or less and TTL 128 or more, above 300/s per destination. Suricata 1092107 and 1092108: SYN without ACK,
rate by destination; 1092109: SYN with `sameip`.

**Look-alikes.** Internet SYN scanners also send many option-less SYNs: Suricata 1092107 and 1092108 fired on about 2.0k
benign-subset flows each, mostly scans to :3128 (section 6). A host opening hundreds of connections per second would
cross the rate. LAND has no benign look-alike.

**Evasions.** Adding TCP options or a normal window to flood SYNs evades 325, 1091120 and 1091121; a flood under the
thresholds or spread over many targets evades the rate rules. The Metasploit module was not run: it was reproduced
with option-less SYN generators.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1499/001/ — OS exhaustion flood; SYN flood
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/dos/tcp/synflood.rb — Metasploit SYN flood, random source, no options
- Attack: https://github.com/antirez/hping — hping3 default window 512 (DEFAULT_SRCWINSIZE)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/ — ET DOS Potential Tsunami SYN Flood (sid 2019404)

**References.**
- ATT&CK: T1499.001 https://attack.mitre.org/techniques/T1499/001/ — Endpoint Denial of Service: OS Exhaustion Flood
- CAPEC: CAPEC-482 https://capec.mitre.org/data/definitions/482.html — TCP Flood
- CVE: none found — searched: cve.org, the rule writers' notes (a SYN flood exploits no vulnerability)

### Rules 327, 328, 329, 330, 1091130, 1091131, 1091132, 1091133, 1091134, 1092110, 1092111, 1092112, 1092113 and 1092114 — T1499.002 Service Exhaustion Flood (slowhttptest, Slowloris, DHCP starvation, SYN-ACK reflection, TCP reset)

**Attack.** Five ways to exhaust a service. Slowhttptest and Slowloris open many HTTP connections and send the request
headers slowly, never finishing them, so the server's connection slots stay busy. DHCPig and yersinia flood DHCP
DISCOVERs from random client MACs until the address pool is empty. A SYN-ACK reflection makes third-party servers send
the victim unsolicited SYN-ACKs. A reset attack (nping, ettercap, netwox) floods RST segments to tear down connections.

**Signal.** Slow HTTP: client to server, the tools' fixed strings in the incomplete request: Slowhttptest's Referer
"TESTING_PURPOSES_ONLY", Slowloris's "X-a: " keep-alive header, malformed "en-US,en,q=0.5" Accept-language or
slowloris.pl's typo'd User-Agent ".NET CLR 2.0.503l3". DHCP: DISCOVERs to UDP 67 from many distinct client MACs per
second. SYN-ACK reflection: hundreds of SYN-ACKs per second to one host. Reset: a flood of bare RSTs to one host.
Distinctive because the strings are the tools' own, a LAN sees a few new DHCP clients per second, a host receives one
SYN-ACK per connection it opened, and normal aborts send occasional RST+ACK, not floods of bare RST.

**Rule logic.** MMT 327: http.referer equals one of Slowhttptest's three version strings; 328: TCP payload contains
"X-a: " or "en-US,en,q=0.5" (the request never completes, so it scans the payload); 329: 30 distinct chaddr values in
DHCP requests per 15 s, read from the payload after the magic cookie (a DPI workaround: MMT-DPI has no DHCP fields);
330: 200 SYN-ACKs per destination in 1 s. No MMT rule for the reset capture. Snort 1091130: "Referer:
TESTING_PURPOSES_ONLY" on the client stream; 1091131: ".NET CLR 2.0.503l3"; 1091132: DISCOVER (cookie plus option 53
= 1) above 50/s per destination; 1091133: SYN-ACK with window 512 above 300/s per destination; 1091134: bare RST above
200/s per destination. Suricata 1092110: the Slowhttptest Referer; 1092111: repeated "X-a:" headers, rate-gated; 1092112:
DISCOVER flood to UDP 67; 1092113: SYN-ACK rate by destination; 1092114: RST rate by destination.

**Look-alikes.** A forged RST is byte-identical to a real one, and benign traffic is full of resets, which is why the
MMT writer wrote no reset rule; the bare-RST choice keeps ordinary RST+ACK aborts out of Snort 1091134. A host opening
many outbound connections receives many SYN-ACKs (Suricata 1092113 has the highest FP risk of the set). Boot storms
can raise DHCP rates. The string rules have no known benign source.

**Evasions.** Changing the tools' default Referer, header or User-Agent evades the slow-HTTP rules; a DHCP flood that
reuses MACs or stays under 30 distinct per 15 s evades 329; floods kept under the thresholds or using RST+ACK evade the
rate rules. 329 assumes the DHCPig option layout. Slowhttptest, DHCPig and the reset tools were reproduced by
emulators.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1499/002/ — service exhaustion flood
- Attack: https://github.com/shekyan/slowhttptest — Slowhttptest's fixed Referer strings
- Attack: https://github.com/gkbrk/slowloris — Slowloris "X-a" drip header and Accept-language
- Attack: https://github.com/kamorin/DHCPig — DISCOVER flood with random chaddr
- Attack: https://github.com/antirez/hping — SYN-ACK and RST floods
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/ — ET SCAN Simple Slowloris Flooder (sid 2016033)

**References.**
- ATT&CK: T1499.002 https://attack.mitre.org/techniques/T1499/002/ — Endpoint Denial of Service: Service Exhaustion Flood
- CAPEC: CAPEC-469 https://capec.mitre.org/data/definitions/469.html — HTTP DoS; CAPEC-125 https://capec.mitre.org/data/definitions/125.html — Flooding; CAPEC-482 https://capec.mitre.org/data/definitions/482.html — TCP Flood
- CVE: none found — searched: cve.org, the rule writers' notes (these floods exploit no vulnerability)

### Rules 332, 1091140, 1091141, 1092115 and 1092116 — T1499.003 Application Exhaustion Flood (GoldenEye and HULK against a web server)

**Attack.** GoldenEye and HULK flood a web server with HTTP requests over many keep-alive connections, randomizing
URLs, query strings and User-Agents so caches and simple signatures do not help, until the server's workers or CPU
run out.

**Signal.** HTTP, client to server: hundreds of requests per second from one client to one server, carrying the
tools' header habits: GoldenEye's misspelled Content-Type "application/x-url-encoded", HULK's fixed Accept-Charset
"ISO-8859-1,utf-8;q=0.7,*;q=0.7", and Cache-Control no-cache in both. Distinctive because a browser loads a page with a
few dozen requests and then idles, and the misspelled Content-Type is the tool's own.

**Rule logic.** MMT 332: at least 80 HTTP requests per (source, destination) in 1 s, covering both captures. Snort
1091140: GoldenEye's Content-Type above 20 in 2 s per destination; 1091141: HULK's Accept-Charset above 20 in 2 s per
destination. Suricata 1092115 and 1092116: Cache-Control no-cache (GoldenEye also max-age=0) in http.header, with a
detection_filter by destination.

**Look-alikes.** A browser opening many parallel connections to a CDN host, or an API client in a tight loop:
MMT 332 fired on 14 benign-subset flows (section 6). A legacy browser can send HULK's Accept-Charset, hence the rate
gate in 1091141. Cache-Control no-cache is common, so the Suricata rules rest on their rate.

**Evasions.** A distributed flood with each source under 80/s evades 332; editing the tools' headers evades the Snort
rules; a slower flood evades all of them. HULK was reproduced by a port of hulk.py for the MMT and Snort tests.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1499/003/ — application exhaustion flood
- Attack: https://github.com/jseidl/GoldenEye — keep-alive, randomized headers, misspelled Content-Type
- Attack: https://github.com/grafov/hulk — random query, User-Agent pool, fixed Accept-Charset, no-cache
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/ — ET DOS Inbound GoldenEye DoS attack (sid 2018208)

**References.**
- ATT&CK: T1499.003 https://attack.mitre.org/techniques/T1499/003/ — Endpoint Denial of Service: Application Exhaustion Flood
- CAPEC: CAPEC-469 https://capec.mitre.org/data/definitions/469.html — HTTP DoS; CAPEC-488 https://capec.mitre.org/data/definitions/488.html — HTTP Flood
- CVE: none found — searched: cve.org, the rule writers' notes (an HTTP flood exploits no vulnerability)

### Rules 340, 341, 1091201, 1091203, 1092201 and 1092203 — T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol (Caldera FTP upload, hping3 ICMP)

**Attack.** Two captures. In the FTP one, Caldera's stockpile ability d754878c "Exfil Compressed Archive to FTP Server"
uploads the staged, compressed archive to an adversary FTP server with curl -T (Linux) or FtpWebRequest UploadFile
(Windows), naming the remote file YYYYMMDDHHMMSS-exfil-PAW-ARCHIVE_NAME. In the ICMP one, hping3 -1 -E FILE -d SIZE
copies the next SIZE bytes of a file into the data of each ICMP echo request, so the file leaves the network a slice per
ping.

**Signal.** FTP control channel, client to server: a STOR command whose argument is 14 digits, "-exfil-", the agent paw,
"-" and the archive name. Distinctive because the ability hard-codes this name and no FTP client or backup tool names
uploads that way. ICMP: echo requests (type 8, code 0) from one host whose data matches none of the fills that ping
tools use (iputils/BSD byte counter, Windows "abcdefghijklmnopqrstuvw", BusyBox or hping3 repeated byte, zeros, Cisco
0xABCD, 0xff padding), several in a short time. Distinctive because system pings always send fixed fills, while file
data changes from packet to packet.

**Rule logic.** MMT 340: one delay-0 property scans the STOR line of any TCP payload (first 512 bytes, port independent)
for "-exfil-", one alert per STOR; 341: per (source, destination) 10 s tumbling counter of echo requests with 24 or more
data bytes and no standard fill, alert at the 3rd. Snort 1091201: flow to_server, "STOR " at depth 5, "-exfil-" within
40 bytes and a pcre for the 14-digit timestamp form; 1091203: itype 8, dsize over 32, five negated fill contents,
detection_filter 5 per source in 60 s. Suricata 1092201: ftp, "STOR " at depth 5, "-exfil-" exactly 14 bytes after it,
pcre on the whole name; 1092203: itype 8, dsize over 31, four negated fill contents, detection_filter 5 per source in 60
s.

**Look-alikes.** Ordinary FTP uploads (lab benign: notes-2026-12.txt, backup-20261205.tar.gz, a plain backup archive)
stay silent; a user naming a file with "-exfil-" would alert. Monitoring tools that ping with custom or changing
payloads alert on the ICMP rules: on the CSE-CIC-IDS2018 benign subset Snort 1091203, Suricata 1092203 and MMT 341 fired
on 276, 230 and 48 flows of inbound pings with non-standard payloads (section 6).

**Evasions.** A renamed upload (an operator editing the ability), FTPS or SFTP, and Caldera's HTTP exfiltration
abilities evade the FTP rules. For ICMP: fewer packets than the threshold (a throttled hping3), data shorter than 24 to
32 bytes per packet, data encoded to look like a fill, data in echo replies or other ICMP types.

**Sources.**
- Attack: https://github.com/mitre/stockpile/blob/master/data/abilities/exfiltration/d754878c-17dd-46dc-891c-a993f8a10336.yml — the ability's Linux and Windows commands and the remote-name pattern
- Attack: https://github.com/antirez/hping/blob/master/datafiller.c — hping3 -E reads the file into each packet
- Attack: https://linux.die.net/man/8/hping3 — hping3 -1, -E/--file and -d options
- Detection: https://attack.mitre.org/techniques/T1048/003/ — DET0149: outbound FTP flows after staging and compression, abnormal outbound flows over unencrypted protocols
- Detection: https://github.com/iputils/iputils/blob/master/ping/ping_common.c — iputils fill (byte i at offset i); https://github.com/mirror/busybox/blob/master/networking/ping.c — BusyBox fill; https://live.paloaltonetworks.com/t5/general-topics/icmp-covert-channel-allow-only-icmp-ping-packet-that-has/td-p/259933 — the Windows ping payload
- Detection: https://rules.emergingthreats.net/open/ — ET Open 2027763/2032916 ICMP tunnel rules, used as the pattern for 1091203

**References.**
- ATT&CK: T1048.003 https://attack.mitre.org/techniques/T1048/003/ — Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol; T1048 https://attack.mitre.org/techniques/T1048/ — Exfiltration Over Alternative Protocol
- CAPEC: none found — searched: fetch_intel.py T1048.003 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: fetch_intel.py T1048.003, the stockpile ability, hping3 sources, ET Open (abuse of FTP and ICMP, no vulnerability)

### Rules 342, 343, 1091205, 1091206, 1092205 and 1092206 — T1071.004 Application Layer Protocol: DNS (dnscat2)

**Attack.** dnscat2 runs a command session inside DNS: the client hex-encodes each message into the query name and the
server answers in TXT, CNAME, MX, A or AAAA records. Started without a domain, the client sends "dnscat.HEX" straight to
the server (direct or tag mode); with an attacker domain it sends HEX.HEX.DOMAIN through the resolver hierarchy (domain
mode). The client polls about once per second.

**Signal.** DNS over UDP, client to server, queries (QR=0). Direct mode: the name starts with the label "dnscat"
followed by hex digits, the tag hard-coded in dnscat2 (WILDCARD_PREFIX in driver_dns.c) that no resolver or application
uses. Domain mode: long all-hex labels (a dnscat2 message header alone is 9 bytes, 18 hex digits) under one base domain,
repeated about every second. Distinctive because host names are words, not long hex strings, and a client re-uses a
cached name instead of asking a new hex name every second.

**Rule logic.** MMT 342: question name parsed from udp.p_payload, first label "dnscat" (any case) then a hex label, one
alert per client and server per 10 s; 343: labels before the base domain all hex, 18 or more digits in total with one
label of 16 or more, 10 such queries per (client, base domain) in a 60 s tumbling window. Snort 1091205: "|06|dnscat" at
offset 12 of a query (QR bit clear); 1091206: one question and no other records, first label 16 to 63 bytes starting
with 16 hex digits, detection_filter more than 10 per source in 60 s. Suricata 1092205: dns.query starts with "dnscat."
then 18 hex characters; 1092206: first label 18 to 60 lowercase hex characters with a dnscat2 message type (00 to 03 or
ff) in hex characters 5-6, detection_filter 10 per source in 60 s.

**Look-alikes.** PTR names, _msdcs GUIDs, CDN and telemetry names and single hex-hash lookups in the lab benign traces
stay silent. Hash-reputation services (anti-virus clouds, mail gateways) that query hex labels more than 10 times a
minute can fire 343, 1091206 and, with a matching type byte, 1092206.

**Evasions.** Base32 or base64 tunnels (iodine, DNSExfiltrator), a tunnel slowed below 10 queries a minute, DNS over
TCP, DoH or DoT, and a modified dnscat2 tag. The dnscat2 server answered NXDOMAIN under Ruby 3 in the MMT and Snort
labs, so their traces hold mostly session-opening queries; Snort's unencrypted run shows real 18-hex-digit polls, and a
full encrypted session is untested.

**Sources.**
- Attack: https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md — hex encoding, the "dnscat." tag or domain postfix, record types, polling
- Attack: https://github.com/iagox86/dnscat2/blob/42f8d783488836c0e24ff25571684170be0a0cc2/client/tunnel_drivers/driver_dns.c — WILDCARD_PREFIX "dnscat" in the client
- Detection: https://attack.mitre.org/techniques/T1071/004/ — DET0400: anomalous DNS query content, long or high-entropy names and high query volume to one domain
- Detection: https://github.com/iagox86/dnscat2 — README: all domains are prefixed with "dnscat." in direct mode

**References.**
- ATT&CK: T1071.004 https://attack.mitre.org/techniques/T1071/004/ — Application Layer Protocol: DNS
- CAPEC: none found — searched: fetch_intel.py T1071.004 --capec
- CVE: none found — searched: fetch_intel.py T1071.004, dnscat2 documentation, ET Open, Talos community (no vulnerability)

### Rules 1092207, 1092208, 1092281 and 1092282 — T1133 External Remote Services (OpenVPN with stolen credentials)

**Attack.** The adversary connects an unauthorised device to the organisation's OpenVPN service with stolen but valid
credentials. On the wire this is an ordinary OpenVPN session start: a client hard reset, then TLS inside the OpenVPN
control channel, then encrypted data.

**Signal.** Over UDP, the first byte of a client datagram is 0x38 (P_CONTROL_HARD_RESET_CLIENT_V2, key id 0) and the
server answers 0x40 (P_CONTROL_HARD_RESET_SERVER_V2), both under 1200 bytes; over TCP the same opcodes follow a 2-byte
length prefix early in the connection. Distinctive because this opcode pair opens every OpenVPN 2.x session and stays in
clear even with tls-auth or tls-crypt. It shows VPN use, not that the credentials were stolen: the credentials and the
device identity travel inside TLS. For that reason MMT and Snort wrote no rule (an "any OpenVPN" rule would flag every
legitimate VPN user, and MMT-DPI 1.10.3 has no openvpn protocol).

**Rule logic.** Suricata only. Helper 1092281 (UDP, to_server, dsize 13 to 1200, 0x38 at depth 1) sets flowbit
g2.ovpn.udp.reset without alerting; 1092207 alerts on the server reply 0x40 when the flowbit is set. Helper 1092282
(TCP, established to_server, client stream under 300 bytes, 0x00 at offset 0 and 0x38 at offset 2) sets
g2.ovpn.tcp.reset; 1092208 alerts on the server segment with 0x40 at offset 2. One alert per session start.

**Look-alikes.** Any legitimate OpenVPN use, including staff VPN to a corporate server: the rules cannot tell stolen
credentials from real ones or an unauthorised device from a managed one, so they are kept as a presence signal. Random
UDP and TLS on port 1194 (lab benign) stay silent; QUIC cannot match the 0x38 half.

**Evasions.** tls-crypt-v2 (opcode 0x50, not covered), a non-zero key id on reconnect, OpenVPN inside another tunnel or
behind an HTTP proxy CONNECT, and other VPN products (WireGuard, IPsec, SSL VPNs).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1133/ — External Remote Services
- Attack: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/openvpn.c — OpenVPN hard-reset opcodes and TCP length prefix
- Detection: https://raw.githubusercontent.com/ntop/nDPI/dev/src/lib/protocols/openvpn.c — nDPI dissector logic for OpenVPN

**References.**
- ATT&CK: T1133 https://attack.mitre.org/techniques/T1133/ — External Remote Services
- CVE: none found — searched: the tool sources and the ATT&CK page (abuse of a remote service with valid credentials, no vulnerability)

### Rules 345, 1091209 and 1092209 — T1205.001 Traffic Signaling: Port Knocking (knockd)

**Attack.** knockd sniffs the interface and, when one source sends connection attempts to a secret sequence of closed
ports within seq_timeout (the shipped knockd.conf opens SSH on 7000, 8000, 9000 within 5 s), opens a hidden port for
that source. The knock client sends one non-blocking connect per port and closes it at once, then connects to the opened
port.

**Signal.** TCP between one client and one server: bare SYNs to a few distinct closed ports in seconds (refused with
RST/ACK by the knockd host), then the first successful handshake on another port. Distinctive because a normal client
connects to a port it knows is open and retries the same port when it fails; several distinct dead ports right before a
first handshake, or a burst of refusals from exactly the default knock ports, is the knock.

**Rule logic.** MMT 345: per-pair list of SYN-only destination ports that never got a SYN-ACK; a SYN-ACK on another port
within 30 s of the first, with 3 to 10 dead ports, alerts once per pair per 30 s. Snort 1091209: stateless bare SYNs to
the packaged knock ports 7000, 9000, 12345, 54321, 24680, 13579 (8000 left out as a common web port), detection_filter 2
per source in 5 s; Snort cannot check the order across flows. Suricata 1092209: RST/ACK from 7000, 8000 or 9000 to one
client, detection_filter by destination 2 in 5 s, so it fires from the 3rd refusal; an ordered xbits chain was dropped
as non-deterministic.

**Look-alikes.** A client trying several dead ports before finding the right one (MMT 345), two SYNs to a real service
on 7000 or 9000 or SYN retransmissions to a filtered 9000 (Snort 1091209), a port scan or retries hitting closed
7000/8000/9000 within 5 s (Suricata 1092209). On the CSE-CIC-IDS2018 benign subset MMT 345 fired on 5 flows (section 6).

**Evasions.** A custom knock sequence (Snort and Suricata key on the default ports), UDP knocks (knock -u), knocks
spread over more than 5 s (Snort, Suricata) or 30 s (MMT), single-packet authorization (fwknop), and knocks from one
host with the connection from another. Suricata 1092209 is blind when the knockd host drops knocks instead of refusing
them.

**Sources.**
- Attack: https://github.com/jvinet/knock/blob/master/knockd.conf — openSSH sequence 7000, 8000, 9000, seq_timeout 5, tcpflags syn
- Attack: https://github.com/jvinet/knock/blob/master/src/knock.c — one non-blocking connect per port, closed at once
- Detection: https://attack.mitre.org/techniques/T1205/001/ — DET0302: a source touches a short sequence of closed ports, then completes the first successful handshake

**References.**
- ATT&CK: T1205.001 https://attack.mitre.org/techniques/T1205/001/ — Traffic Signaling: Port Knocking; T1205 https://attack.mitre.org/techniques/T1205/ — Traffic Signaling
- CAPEC: none found — searched: fetch_intel.py T1205.001 --capec
- CVE: none found — searched: fetch_intel.py T1205.001, knockd sources and the ATT&CK page (no vulnerability)

### Rules 346, 347, 348, 1091211, 1091212, 1091213, 1092212 and 1092213 — T1219 Remote Access Software (TeamViewer over TCP and UDP)

**Attack.** The adversary uses TeamViewer as an alternate command-and-control channel. The client resolves TeamViewer's
master and router servers (master*.teamviewer.com, router*.teamviewer.com), connects out on TCP or UDP 5938 (falling
back to TCP 443, then HTTP on 80) and may switch to direct UDP with the peer; the remote-control session runs inside
that channel.

**Signal.** TCP: a payload starting with the TeamViewer message bytes 0x17 0x24 (keep-alive 17 24 1B 00 00 and command
packets) on port 5938, or a run of 0x17 0x24 / 0x11 0x30 messages on another port, or the HTTP User-Agent "Mozilla/4.0
(compatible; MSIE 6.0; DynGate)". UDP: more than 13 bytes with 0x17 0x24 at payload offset 11, on 5938. DNS: a query for
a .teamviewer.com name other than www. Distinctive because 0x17 0x24 starts no common protocol (TLS application data is
0x17 0x03), 5938 is TeamViewer's registered port, DynGate is TeamViewer's client name, and only the client resolves the
master and router names.

**Rule logic.** MMT 346 (TCP, reads tcp.p_payload because MMT-DPI exposes no teamviewer fields): first 0x17 0x24 on
5938, or 4 TeamViewer messages per pair in 60 s on other ports, or DynGate; 347 (UDP): marker at offset 11 on 5938, or 4
marked datagrams in a row per pair; 348: DNS name ending ".teamviewer.com" not starting "www", one alert per client per
180 s. Snort 1091211: to_server on TCP 5938, "|17 24|" at depth 2; 1091212: UDP to or from 5938, dsize over 13, "|17
24|" at offset 11; 1091213: query name containing "|0A|teamviewer|03|com|00|" and not "www". Suricata 1092212:
established to_server on TCP 5938, dsize over 2, "|17 24|" at depth 2; 1092213: UDP to or from 5938, dsize over 13, "|17
24|" at offset 11. No thresholds except MMT's per-pair throttles.

**Look-alikes.** Legitimate TeamViewer use by IT staff fires every rule: they detect the tool, not its intent. Browsing
other teamviewer.com hosts (login, download pages such as get.teamviewer.com) fires 348 and 1091213. Crafted benign
traces (TLS on 443, HTTP on 80, www.teamviewer.com, random UDP) stay silent.

**Evasions.** All evidence is crafted from the nDPI, ET Open and TeamViewer byte descriptions: no real TeamViewer client
ran, so framing and timing are untested. The 443/80 fallback is not covered by Snort or Suricata, and by MMT only with 4
messages a minute or the DynGate User-Agent. A custom User-Agent, DNS over HTTPS or a hosts-file entry, other remote
access tools (AnyDesk, RustDesk), and a change of framing bytes in a later version also evade.

**Sources.**
- Attack: https://www.teamviewer.com/en/global/support/knowledge-base/teamviewer-remote/troubleshooting/ports-used-by-teamviewer/ — TCP/UDP 5938, TCP 443 and 80 fallback, master and router server names
- Attack: https://attack.mitre.org/techniques/T1219/ — Remote Access Tools
- Detection: https://github.com/ntop/nDPI/blob/dev/src/lib/protocols/teamviewer.c — TCP 0x17 0x24 / 0x11 0x30 and UDP offset-11 markers
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET Open 2008794/2008795 (keep-alive 17 24 1B 00 00 on 5938), 2009475 (DynGate User-Agent), 2060630 (teamviewer.com DNS lookup)

**References.**
- ATT&CK: T1219 https://attack.mitre.org/techniques/T1219/ — Remote Access Tools
- CAPEC: none found — searched: fetch_intel.py T1219 --capec
- CVE: none found — searched: fetch_intel.py T1219, ATT&CK T1219, the ET Open TeamViewer rules (tool use, no vulnerability)

### Rules 349, 350, 1091215 and 1092214 — T1557.003 Adversary-in-the-Middle: DHCP Spoofing (DHCPig and a rogue DHCP server)

**Attack.** DHCPig sends DHCP DISCOVERs, each from a new fake client hardware address, and completes the leases until
the legitimate server's pool is empty. A rogue DHCP server on the segment then answers new clients with a lease whose
router and DNS server are the attacker, putting it in the middle of their traffic.

**Signal.** DHCPv4 over UDP 68 to 67. Starvation: many DISCOVERs with distinct client hardware addresses in seconds;
pig.py's fake MACs start DE:AD, and its DISCOVER carries a fixed option list (a macOS parameter request list plus a
lease time of 10000 s that real clients do not send in a DISCOVER). Rogue server: OFFER or ACK from a second server
identifier on a segment that normally has one. Distinctive because each real client has one MAC and discovers once per
boot or lease loss, and a segment has one DHCP server.

**Rule logic.** MMT 349 (BOOTP parsed from udp.p_payload, MMT-DPI dhcp has no fields): 20 distinct chaddr in DISCOVERs
in one global 10 s tumbling window; 350: OFFER or ACK (option 53 = 2 or 5) from a server identifier (option 54, else the
source) other than one seen in the previous 300 s, up to 8 servers tracked. Snort 1091215: "|01 01 06|" at depth 3, "|DE
AD|" at chaddr offset 28 and the magic cookie at 236, no threshold. Suricata 1092214: dsize over 260, the exact pig.py
option sequence after the magic cookie at offset 236 and lease time 10000 with an 8-character hostname. Snort and
Suricata have no rogue-server rule: telling a rogue server from the real one needs a learned baseline; MMT 350 keeps
that state.

**Look-alikes.** A mass boot of 20 machines in 10 s (349), redundant DHCP servers or failover pairs (350), a NIC whose
MAC really starts DE:AD (1091215). Three normal DORA exchanges and dhclient/udhcpc leases in the lab benign traces stay
silent. On the CSE-CIC-IDS2018 benign subset MMT 350 fired on 2 flows (section 6).

**Evasions.** A slow starvation (fewer than 20 new MACs per 10 s), DHCPv6, a tool run with a chosen client MAC or a
patched prefix (1091215), another option list (1092214), starvation through a relay split across captures, and a rogue
server alone on a segment whose legitimate server stays silent for 300 s.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1557/003/ — rogue DHCP server handing out adversary-owned gateway and DNS, DHCP exhaustion
- Attack: https://github.com/kamorin/DHCPig — pig.py DISCOVER with a random chaddr until the pool is exhausted; commit 8d117166 keeps the DE:AD: MAC prefix
- Attack: https://http.kali.org/kali/pool/main/d/dhcpig/dhcpig_1.6.orig.tar.gz — DHCPig 1.6 pig.py option list
- Detection: https://attack.mitre.org/techniques/T1557/003/ — DET0468: rogue DHCP server activity, DHCP exhaustion, multiple competing DHCP OFFERs seen by packet capture or IDS (AN1291)
- Detection: https://capec.mitre.org/data/definitions/697.html — CAPEC-697 DHCP Spoofing

**References.**
- ATT&CK: T1557.003 https://attack.mitre.org/techniques/T1557/003/ — Adversary-in-the-Middle: DHCP Spoofing; T1557 https://attack.mitre.org/techniques/T1557/ — Adversary-in-the-Middle
- CAPEC: CAPEC-697 https://capec.mitre.org/data/definitions/697.html — DHCP Spoofing
- CVE: none found — searched: fetch_intel.py T1557.003, ATT&CK T1557.003, CAPEC-697, DHCPig README, ET Open (protocol abuse, no vulnerability)

### Rules 351, 1091217, 1091218 and 1092215 — T1565.002 Transmitted Data Manipulation (dnschef spoofed DNS answer)

**Attack.** dnschef is a DNS proxy the adversary puts in the victim's resolution path (as its configured resolver or
behind a redirection). For chosen names it answers with "cooked" records pointing to an attacker IP and proxies the
rest, so the victim is sent to the malicious host.

**Signal.** DNS over UDP from port 53: a response with QR, AA and RA set, one question, at least one answer, no
authority and no additional record, whose first answer has TTL 0. Distinctive because dnschef builds each cooked reply
with DNSHeader(qr=1, aa=1, ra=1) and RR(qname, type, rdata) without a ttl, so dnslib's default TTL 0 goes on the wire
and the client's EDNS OPT record is not echoed; recursive resolvers answer with AA=0 and authoritative zones use
non-zero TTLs.

**Rule logic.** MMT 351: from source port 53, header checks on udp.p_payload (opcode 0, rcode 0, AA=1, counts 1/1+/0/0),
skip the question and first answer name, read the TTL; one alert per server and client per second. Snort: helper 1091218
sets flowbit sg2.dns_edns_query, without alerting, on a query that carries an OPT record; 1091217 alerts on a reply in
that flow with counts 1/1/0/0, QR+AA+RA and an A record "C0 0C 00 01 00 01" with TTL 0 and length 4. Suricata 1092215:
UDP from port 53, dsize over 28, QR, AA and RA bits, ANCOUNT above 0, then "c0 0c" at offset 12 and, after the
type, class IN and a zero TTL.

**Look-alikes.** dnsmasq answering its own host records with its default local-ttl 0 has the same form: MMT 351 fires on
it for queries without EDNS, Suricata 1092215 fires on it (lab look-alike trace); Snort 1091217 stays silent because it
also requires an EDNS query. Small home routers running dnsmasq are a known false-positive source. dnsmasq authoritative
with TTL 3600 and unbound local-data stay silent.

**Evasions.** dnschef patched to set a TTL, other spoofing tools (ettercap dns_spoof, bettercap) with their own TTLs,
non-authoritative spoofed answers, DNS over TCP. Snort 1091217 misses victims whose stub resolver sends no OPT record
(the Windows stub resolver, glibc without edns0).

**Sources.**
- Attack: https://github.com/iphelix/dnschef/blob/master/dnschef.py — cooked replies with DNSHeader(qr=1, aa=1, ra=1) and RR without ttl
- Attack: https://github.com/paulc/dnslib/blob/master/dnslib/dns.py — RR default ttl=0
- Detection: https://attack.mitre.org/techniques/T1565/002/ — DET0254: anomalies in transmitted data, man-in-the-middle modification
- Detection: https://www.rfc-editor.org/rfc/rfc6891#section-7 — EDNS OPT record in queries and responses (used by 1091217)

**References.**
- ATT&CK: T1565.002 https://attack.mitre.org/techniques/T1565/002/ — Data Manipulation: Transmitted Data Manipulation; T1565 https://attack.mitre.org/techniques/T1565/ — Data Manipulation
- CAPEC: none found — searched: fetch_intel.py T1565.002 --capec (its only mapped pattern is the Bluetooth KNOB attack, unrelated)
- CVE: none found — searched: fetch_intel.py T1565.002, dnschef README and source, ET Open (no vulnerability)

### Rules 352, 1091219 and 1092216 — T1571 Non-Standard Port (SSH session on port 2200)

**Attack.** The adversary runs SSH on a port not associated with it (TCP 2200 instead of 22) and connects to it, so
port-based filtering and monitoring that watch tcp/22 miss the remote shell.

**Signal.** TCP: a payload that starts with the SSH identification string "SSH-2.0-" or "SSH-1.99-" (RFC 4253 section
4.2) while the server port is not 22. Distinctive because every SSH connection opens with that cleartext banner from
both sides; on another port it is SSH where the port does not announce it.

**Rule logic.** MMT 352: both ports differ from 22 and tcp.p_payload starts with the banner (MMT-DPI exposes no banner
attribute); two alerts per session (server and client banner). Snort 1091219: established to_server to port !22, "SSH-"
at depth 4 and pcre for the protocol version, one alert per flow. Suricata 1092216: the ssh app-layer parser on
destination port !22, ssh.proto "2.0", threshold limit 1 per source per 300 s.

**Look-alikes.** The same session on port 22 (lab benign) stays silent. Every SSH service on an alternative port (2222
for Git hosting or containers, 830 NETCONF over SSH) alerts: the rules report the protocol and port mismatch, not
intent.

**Evasions.** SSH wrapped in TLS (stunnel) or HTTP, SSH on port 22 itself, and other protocols on non-standard ports
(only SSH is checked).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1571/ — protocol and port pairings not typically associated
- Attack: https://www.rfc-editor.org/rfc/rfc4253#section-4.2 — the SSH identification string
- Attack: https://man.openbsd.org/sshd_config — the sshd Port option
- Detection: https://attack.mitre.org/techniques/T1571/ — DET0227: protocols inconsistent with the assigned port
- Detection: https://rules.emergingthreats.net/open/ — ET 2023753, protocol on a non-standard port pattern

**References.**
- ATT&CK: T1571 https://attack.mitre.org/techniques/T1571/ — Non-Standard Port
- CAPEC: none found — searched: fetch_intel.py T1571 --capec
- CVE: none found — searched: fetch_intel.py T1571, ATT&CK T1571, ET Open (no vulnerability)

### Rules 353, 354, 1091221, 1091222, 1092217 and 1092218 — T1595.002 Active Scanning: Vulnerability Scanning (nmap -sV --script vuln)

**Attack.** nmap scans the target's ports, identifies the software on the open ones (-sV) and runs the NSE "vuln"
scripts, which fire hundreds of HTTP probes for known vulnerable paths and products at each web port. Version detection
sends fixed probe strings from nmap-service-probes, and every NSE HTTP script goes through nselib/http.lua.

**Signal.** HTTP, client to server: the NSE User-Agent "Mozilla/5.0 (compatible; Nmap Scripting Engine;
https://nmap.org/book/nse.html)", and the identify_404 probes /nmaplowercheck and /NmapUpperCheck followed by a Unix
timestamp, which survive a changed User-Agent; MMT also looks for /Nmap/folder/check and the -sV probes
"/nice%20ports%2C/Tri%6Eity.txt%2ebak" and "sip:nm@nm". TCP: probe segments (SYN, FIN or Xmas) to 20 distinct ports of
one host in 5 s. Distinctive because these strings are compiled into nmap and no browser or library sends them, and
normal clients do not fan out over 20 ports in seconds.

**Rule logic.** MMT 353: bounded multi-string scan of the first 2048 bytes of tcp.p_payload, one alert per (source,
destination, source port) per second; 354: per-pair 5 s tumbling window over distinct destination ports, alert at 20
(the pilot rule 265 design). Snort 1091221: http_header field user-agent contains "Nmap Scripting Engine"; 1091222:
http_uri starts "/nmaplowercheck". Suricata 1092217: http.user_agent contains "Nmap Scripting Engine"; 1092218: http.uri
pcre for /nmaplowercheck or /NmapUpperCheck plus 9 or more digits. No thresholds on the string rules.

**Look-alikes.** Browser-like requests in the lab benign traces stay silent. Authorised vulnerability scanners alert
(true scans); 354 also fires on any port scan, not only vulnerability scans.

**Evasions.** A changed NSE User-Agent (--script-args http.useragent=...) together with scripts that skip the 404 probe,
non-HTTP targets (the -sV probes alone are not detected by Snort or Suricata; the FourOhFourRequest probe was not sent
against nginx), HTTPS targets, other scanners (OpenVAS, Nessus), and slow scans (-T0, -T1) for 354.

**Sources.**
- Attack: https://github.com/nmap/nmap/blob/master/nselib/http.lua — USER_AGENT default and identify_404 URLs
- Attack: https://github.com/nmap/nmap/blob/master/nmap-service-probes — FourOhFourRequest and SIPOptions probes
- Attack: https://nmap.org/book/man-port-scanning-techniques.html — what -sS, -sT, -sF and -sX send
- Detection: https://attack.mitre.org/techniques/T1595/002/ — DET0867: anomalous syntax and gratuitous traffic patterns of scanning tools
- Detection: https://rules.emergingthreats.net/open/ — ET Open 2009358, Nmap Scripting Engine User-Agent; https://nmap.org/book/nse-usage.html — NSE usage and the http library 404 identification

**References.**
- ATT&CK: T1595.002 https://attack.mitre.org/techniques/T1595/002/ — Active Scanning: Vulnerability Scanning
- CAPEC: none found — searched: fetch_intel.py T1595.002 --capec (only the generic Footprinting pattern via the parent T1595, not kept)
- CVE: none found — searched: fetch_intel.py T1595.002, nmap documentation, ET Open (scanning exploits no vulnerability)

### Rules 355, 356, 1091223, 1091224, 1091225, 1092219, 1092220, 1092221, 1092222 and 1092223 — T1595.003 Active Scanning: Wordlist Scanning (dirb and gobuster over HTTP)

**Attack.** Wordlist scanners request one path per word of a list against a web server and keep the paths that do not
answer 404 (dirb in the HTTP1 capture, gobuster dir mode in HTTP2). Before each directory dirb calibrates "not found" by
requesting randomfile1 and frand2; on a LAN both tools send hundreds of requests per second.

**Signal.** Server to client: a stream of HTTP 404 responses to one client (30 or more in 10 s), whatever tool or
User-Agent is used. Client to server: tool fingerprints, dirb's calibration URIs /randomfile1 and /frand2, dirb's
default User-Agent "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)" (truncated, 50 bytes) in a burst, and gobuster's
"gobuster/VERSION" User-Agent. Distinctive because a browser asks for paths it was given, so only a few of its requests
miss, while a wordlist scan misses on almost every request; the names and User-Agents are the tools' compiled-in
defaults.

**Rule logic.** MMT 355: 404 status lines from one server to one client, 10 s tumbling counter, alert at 30; 356:
"User-Agent: gobuster/" in the first 2048 bytes of a request, one alert per pair per 10 s. Snort 1091223: http_uri
exactly "/randomfile1"; 1091224: http_stat_code 404, detection_filter by destination more than 50 in 10 s; 1091225:
user-agent field starts "gobuster/". Suricata 1092219: http.uri pcre for /randomfile1 or /frand2 with an optional
extension; 1092220: http.user_agent equal to dirb's 50-byte string, detection_filter 20 per source in 10 s; 1092221:
http.user_agent starts "gobuster/"; 1092222 (HTTP1) and 1092223 (HTTP2): http.stat_code 404, detection_filter by
destination 30 in 10 s.

**Look-alikes.** Link checkers, crawlers and pages that reference many missing assets fire the 404-burst rules (355,
1091224, 1092222, 1092223); the lab benign browsing (6 404s in 21 requests) stays silent. dirb's IE6 User-Agent is
shared with old clients, which is why MMT has no dirb User-Agent rule and Suricata 1092220 needs exact length and a
burst. The URI and User-Agent fingerprint rules have no known benign look-alike.

**Evasions.** Throttled scans (dirb -z, gobuster delay option) slower than the thresholds, servers that answer 200 or
302 for unknown paths (wildcard responses), HTTPS, and a custom or random User-Agent (gobuster -a or --random-agent,
dirb -a) for the User-Agent rules; the 404-burst rules still see a scan with a changed User-Agent.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1595/003/ — wordlist scanning with Dirb, DirBuster and GoBuster
- Attack: https://sources.debian.org/data/main/d/dirb/2.22+dfsg-5/src/calculanec.c — dirb's randomfile1 and frand2 not-found calibration
- Attack: https://sources.debian.org/data/main/d/dirb/2.22+dfsg-5/src/global.h — dirb's default User-Agent
- Attack: https://github.com/OJ/gobuster/blob/master/libgobuster/helpers.go — DefaultUserAgent "gobuster/" plus VERSION
- Detection: https://attack.mitre.org/techniques/T1595/003/ — DET0868 Detection of Wordlist Scanning: large quantities of requests from a single source
- Detection: https://rules.emergingthreats.net/open/ — ET Open 2011914/2008186 DirBuster rules, used as the pattern

**References.**
- ATT&CK: T1595.003 https://attack.mitre.org/techniques/T1595/003/ — Active Scanning: Wordlist Scanning
- CAPEC: none found — searched: fetch_intel.py T1595.003 --capec (only the generic Footprinting pattern via the parent T1595, not kept)
- CVE: none found — searched: fetch_intel.py T1595.003, ATT&CK T1595.003, gobuster and dirb documentation, ET Open (no vulnerability)

### Rules 360, 1091301, 1091302, 1092360 and 1092361 — T1003.006 OS Credential Dumping: DCSync (mimikatz lsadump::dcsync of krbtgt)

**Attack.** mimikatz lsadump::dcsync (or impacket secretsdump) poses as a domain controller. It finds the DC's dynamic
RPC port through the endpoint mapper, binds the MS-DRSR directory replication interface (DRSUAPI) over ncacn_ip_tcp,
usually with RPC packet privacy, calls IDL_DRSBind and then IDL_DRSGetNCChanges for the krbtgt account, and receives its
password hashes.

**Signal.** DCE/RPC over TCP on a dynamic port, client to server: a bind (or alter_context) naming DRSUAPI
e3514235-4b06-11d1-ab04-00c04fc2dcd2, then on the same connection a request PDU with opnum 3 (IDL_DRSGetNCChanges). The
bind UUID and the request opnum stay in the clear PDU header even when the stub is sealed. Distinctive because only
domain controllers replicate with each other; workstations and member servers never call DRSGetNCChanges (normal clients
use DsBind and DsCrackNames, opnums 0 and 12).

**Rule logic.** MMT 360: two events on one TCP connection, a bind naming DRSUAPI, then a request with opnum 3; the bind
is remembered for 3600 s in a 2048-slot flow table; one alert per request. Snort 1091301: helper 1091302
(flowbits:noalert) matches the bind PDU `|05 00 0b|` with the DRSUAPI UUID 29 bytes later and sets us26.drsuapi; 1091301
matches a request PDU `|05 00 00|` with data representation `|10 00 00 00|` and byte_tests opnum 3 at offset 22. No port
restriction. Snort's dce_iface/dce_opnum miss every request at packet privacy in 3.7.3.0 (measured), so the rule reads
the header bytes. Suricata 1092360: same design, helper 1092361 sets g3.drsuapi.bind on the bind (UUID within 120
bytes); raw bytes instead of dcerpc.iface, which Suricata 7.0.17 does not attach to requests after an authenticated
bind.

**Look-alikes.** Real DC-to-DC replication sends the same requests and fires all three rules: allow-list domain
controller addresses at deployment. Clients doing DRSUAPI name lookups (DRSBind, DRSCrackNames,
DRSDomainControllerInfo), plain and sealed, stayed silent in every lab.

**Evasions.** Replicating from a host that is (or is added as) a domain controller, such as DCShadow, blends in. Bind
and request on different TCP connections, a DCE/RPC header split across segments, RPC over HTTP (TLS) and SMB3
encryption are missed. DCSync over an SMB named pipe would match the Snort rule (no port restriction) but was not
traced. All rules were proven on crafted traces only.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1003/006/ — DCSync: abuse of the DC replication API (DRSUAPI) to get hashes, e.g. of krbtgt
- Attack: https://raw.githubusercontent.com/gentilkiwi/mimikatz/master/mimikatz/modules/lsadump/kuhl_m_lsadump_dc.c — mimikatz dcsync: ncacn_ip_tcp binding, DRSBind, IDL_DRSGetNCChanges
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/drsuapi.py — MS-DRSR interface UUID and opnums (DRSGetNCChanges = 3)
- Attack: https://blogs.redwan.work/2026/09/active-directory-dcsync-deconstructing.html — drsuapi UUID, dynamic TCP endpoint via EPM, packet privacy
- Attack: https://pubs.opengroup.org/onlinepubs/9629399/chap12.htm — DCE/RPC request PDU, opnum at offset 22
- Detection: https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz — Stamus MS-DRSUAPI IDL_DRSGetNCChanges (opnum 3)
- Detection: https://attack.mitre.org/techniques/T1003/006/ — monitor DRSUAPI replication requests from non-DC hosts

**References.**
- ATT&CK: T1003.006 https://attack.mitre.org/techniques/T1003/006/ — OS Credential Dumping: DCSync; T1003 https://attack.mitre.org/techniques/T1003/ — OS Credential Dumping
- CAPEC: none found — searched: fetch_intel.py T1003.006 --capec (the only candidate, mapped through T1003, is a generic data-collection pattern)
- CVE: none found — searched: cve.org via the ATT&CK page, mimikatz and impacket sources (abuse of a replication right, no vulnerability)

### Rules 361, 1091305, 1091306, 1091307, 1091308, 1092370, 1092371, 1092372 and 1092373 — T1033 System Owner/User Discovery (quser, qwinsta /server)

**Attack.** quser /server:HOST and qwinsta /server:HOST list the sessions and logged-on users of a remote Windows host
through the Terminal Services RPC interfaces (MS-TSTS) reached over SMB named pipes: the legacy WinStation API on
\pipe\Ctx_WinStation_API_service (RpcWinStationEnumerate) or the Local Session Manager TermSrvEnumeration interface on
\pipe\LSM_API_service (RpcOpenEnum, RpcGetEnumResult), depending on the Windows version.

**Signal.** DCE/RPC inside SMB, client to server: a bind naming LegacyApi 5ca4a760-ebb1-11cf-8611-00a0245420ed,
TermSrvEnumeration 88143fd0-c28d-4b2b-8fef-8d882f6a9390 or TermSrvSession 484809d6-4239-471b-b5bc-61df8c23ac48, then a
request with opnum 3-5 (LegacyApi) or opnum 0 (RpcOpenEnum). The UUID is in the clear bind even with packet privacy.
Distinctive because Windows uses these interfaces locally; remotely only session tools and Remote Desktop consoles bind
them, while normal SMB RPC uses srvsvc, wkssvc, lsarpc and samr.

**Rule logic.** MMT 361: one event, a bind or alter_context PDU naming any of the three interfaces; one alert per bind.
Snort 1091305/1091306: helpers 1091307 (LegacyApi) and 1091308 (TermSrvEnumeration) set us26.tsts_legacy /
us26.tsts_enum on the bind; the checkers match a request PDU header and byte_test opnum 3-5 or 0; ports 139 and 445.
Suricata 1092370/1092371: helpers 1092372/1092373 set g3.tsts.legacy / g3.tsts.enum; the checkers need opnum 3 or 0; raw
bytes because Suricata 7.0.17 parses DCERPC in SMB only for a fixed list of pipe names that excludes both pipes.
Rev 2 (2026-12-06, section 4.1): MMT 361, Snort 1091306 and Suricata 1092371 match the `LSM_API_service` pipe-open request
itself, because Samba refuses the pipe before any bind. Helpers 1091308 and 1092373 were removed.

**Look-alikes.** Remote Desktop Services Manager, Task Manager "Users" on a remote server and RDS brokers bind the same
interfaces and alert. net view, srvsvc, wkssvc, lsarpc and samr traffic (Samba lab captures, crafted traces) stayed
silent. The Snort and Suricata flowbit is per connection, so a later request with the same opnum on another pipe of that
SMB connection also fires.

**Evasions.** SMB3 encryption hides the bind. quser against the local host or over RDP makes no network RPC. WMI
(Win32_LogonSession) or srvsvc/wkssvc session enumeration (NetrSessionEnum, NetrWkstaUserEnum) is not covered; a tool
calling other TermSrvEnumeration opnums first misses 1091306 and 1092371. Real Windows quser may use only one interface
or other opnums: all rules were proven on crafted traces only.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- Attack: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/qwinsta — session query of a remote server
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/tsts.py — MS-TSTS interface UUIDs, pipes and opnums
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/examples/tstool.py — qwinsta/quser implementation (RpcOpenEnum, RpcGetEnumResult)
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/4f5ff568-2887-4c50-8b36-38bb85170b58 — MS-TSTS interface UUIDs and named pipes
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/fa654a9c-a67f-4e58-9fa7-5dd0ae6305a1 — RpcWinStationEnumerate (opnum 3)
- Attack: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsts/635a479c-7213-426f-b6be-ffbe381c6302 — TermSrvEnumeration, RpcOpenEnum (opnum 0)
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET sid 2023213 matches qwinsta output text, not the RPC call; nothing on the interfaces

**References.**
- ATT&CK: T1033 https://attack.mitre.org/techniques/T1033/ — System Owner/User Discovery
- CAPEC: CAPEC-577 https://capec.mitre.org/data/definitions/577.html — Owner Footprinting
- CVE: none found — searched: cve.org via the ATT&CK page, impacket sources (discovery through a documented interface, no vulnerability)

### No rule (T1070.005-Indicator_Removal-SMB) — T1070.005 Indicator Removal: Network Share Connection Removal (net use /delete)

**Attack.** After using a remote share, the attacker runs net use \\host\share /delete (or net use * /delete) to remove
the SMB share connection and the trace it leaves on the host. The command acts on the client; the client then closes the
tree and, if it was the last one, the session.

**Signal.** None usable. On the wire the removal is an ordinary SMB2 TREE_DISCONNECT, then a LOGOFF and a TCP close when
it was the last tree. These requests carry only tree and session ids: no share name, path, command line or tool marker.
They are the same messages every client sends when Explorer, a mapped drive or any program closes a share, or on an
idle-timeout teardown.

**Rule logic.** No rule was written in any engine. There is no rule file for this capture in any engine. A rule on
TREE_DISCONNECT would alert on every SMB session end (high FPR), and a rule on the earlier TREE_CONNECT would detect the
connection, not its removal.

**Look-alikes.** Every normal share close looks exactly like the attack, which is why no rule exists.

**Evasions.** Nothing to evade: the evidence is on the host only (command line, event logs).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1070/005/ — Network Share Connection Removal with net use /delete
- Detection: none found — searched: rulegen/snort-G3.md, rulegen/suricata-G3.md, rulegen/mmt-G3.md (no network signal; host evidence only)

**References.**
- ATT&CK: T1070.005 https://attack.mitre.org/techniques/T1070/005/ — Indicator Removal: Network Share Connection Removal; T1070 https://attack.mitre.org/techniques/T1070/ — Indicator Removal
- CAPEC: none found — searched: the Snort writer's note for the capture
- CVE: none found — searched: the ATT&CK pages fetched by the writers (a built-in command, no vulnerability)

### Rules 1091345, 1092310, 1092311 and 1092312 — T1176 Software Extensions: Browser Extensions (Malicious-Browser-Extension forwarding search data)

**Attack.** The dataset names the tool "Malicious-browser-extension", which forwards user search information. The public
project of that name, nigamaviral/Malicious-Browser-Extension, is a Chrome extension loaded unpacked; its background
script posts the browsing history (search queries included), every Cookie header and every typed password to the
attacker's Elasticsearch over HTTP (port 9200), and polls that server for redirect rules and JavaScript/DOM to inject.

**Signal.** HTTP from the infected browser to the collector, client to server. Snort: a POST whose Origin header starts
with "chrome-extension://" and whose body holds a URL ("://"); web pages never send a chrome-extension Origin. Suricata:
the tool's own index paths and document shapes: POST /history/data/ with a body starting {"url":[" and a 10-13 digit
millisecond timestamp, a colon and three spaces before each URL; POST /cookies/data/ or /credentials/data/ with
{"data":{"userid":" and a cookie, password, phishing or scriptphish key; GET /router/data/_search,
/js/data/_search?q=data.userid: or /dom/data/_search?q=data.userid:.

**Rule logic.** MMT: no rule; the MMT writer found no stable public wire format and judged a generic rule (search terms
in a URL to a remote host) too noisy. Snort 1091345: http_method POST, http_header:field origin starting
"chrome-extension://", http_client_body containing "://"; HTTP found on port 9200 by the wizard. Suricata 1092310: POST,
http.uri starts /history/data/, body prefix and pcre for the timestamp encoding. 1092311: POST, uri
^/(cookies|credentials)/data/, body prefix and key. 1092312: GET on the router/js/dom _search paths, threshold limit 1
per 300 s by source (the extension polls every 30-60 s).

**Look-alikes.** Extensions that sync bookmarks or reading lists to their own cleartext HTTP back end fire 1091345; a
real Elasticsearch application with indices named history, cookies or credentials, type "data" and the same JSON shape
would fire the Suricata rules. Web form POSTs, web JSON POSTs with a URL, extension telemetry, Elasticsearch health,
_doc and _bulk writes and Kibana searches stayed silent.

**Evasions.** HTTPS to the collector hides all four. The Suricata rules are tool-specific: other index or field names,
or another extension, evade them. Content-script requests carry the page's Origin and miss 1091345; that is the case for
the other public project of the same name (RaviNayyar/MaliciousBrowserExtension), which posts to 127.0.0.1:3000 and
never leaves the host. Base64 bodies and GET-based exfiltration also miss 1091345.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1176/ — Software Extensions
- Attack: https://attack.mitre.org/techniques/T1176/001/ — Browser Extensions used for persistence and data theft
- Attack: https://github.com/nigamaviral/Malicious-Browser-Extension/blob/master/extension/background.js — request paths, JSON bodies and polling
- Attack: https://raw.githubusercontent.com/nigamaviral/Malicious-Browser-Extension/HEAD/extension/background.js — XHR POST of history URLs as JSON to the collector
- Detection: none found — searched: ET Open emerging-all.rules (chrome-extension: only sid 2022373, a phishing Host header), ET Open 7.0.3 and 7.0.17 rules, Snort 3 community rules, GitHub search for the repository name

**References.**
- ATT&CK: T1176.001 https://attack.mitre.org/techniques/T1176/001/ — Software Extensions: Browser Extensions; T1176 https://attack.mitre.org/techniques/T1176/ — Software Extensions
- CAPEC: CAPEC-698 https://capec.mitre.org/data/definitions/698.html — Install Malicious Extension
- CVE: none found — searched: cve.org via the ATT&CK page and the tool repository (a user-installed extension, no vulnerability)

### Rules 362, 1091335, 1092380, 1092381 and 1092382 — T1187 Forced Authentication (captures T1187-Forced_Authentication-SMB1 and T1187-Forced_Authentication-SMB2, NTLMssp-Extract)

**Attack.** The victim is made to open a UNC path (a document, shortcut or link) on an SMB server the attacker controls.
Windows logs on automatically with NTLM; the capture server (impacket smbserver.py or similar) accepts the
authentication, and the attacker extracts the NetNTLMv2 response from the capture (NTLMssp-Extract reads NTLMSSP type 2
and 3 messages from a pcap) and cracks it offline. The extraction itself is offline and has no wire signal.

**Signal.** Two independent signals. MMT and Snort: the SMB server's NTLMSSP CHALLENGE (type 2), server to client, whose
8-byte server challenge is a fixed capture-tool value; Windows and Samba draw a random challenge for every session. MMT
looks for 41 41 41 41 41 41 41 41 ("AAAAAAAA", the impacket default); Snort also accepts 0xAA x8 (impacket
SimpleSMBServer) and 1122334455667788 (old Responder, impacket SMB1). Suricata: an NTLMSSP_AUTH (type 3), client to
server, from an RFC 1918 address to a non-RFC 1918 address; internal clients authenticate to internal file servers, so
an SMB logon leaving the organisation is the trace of a forced authentication.

**Rule logic.** MMT 362: one event, an NTLMSSP type-2 message in TCP payload with ServerChallenge AAAAAAAA; one alert
per challenge. Snort 1091335: tcp from ports 139/445, flow to_client, content "NTLMSSP|00 02 00 00 00|", pcre skipping
12 bytes and requiring one of the three fixed challenges; works for SMB1 and SMB2 alike, so the SMB2 capture's file only
points to it. Suricata 1092380 (SMB2, |fe|SMB) and 1092381 (SMB1 SESSION_SETUP_ANDX, |ff|SMB|73|): alert smb from the
RFC 1918 list to its negation, content NTLMSSP|00 03 00 00 00|; together they are one version-independent rule. The
ranges are written out because the harness replays with HOME_NET=any. Suricata 1092382 (added 2026-12-06): alert smb, flow
to_client, the NTLMSSP CHALLENGE with ServerChallenge 0xAA×8, 1122334455667788 or 0x41×8, on SMB1 or SMB2, with no address
condition. It is the Suricata counterpart of Snort 1091335 and fires on 0 benign-subset flows.

**Look-alikes.** Samba and Windows servers (random challenge) left MMT and Snort silent; a legitimate impacket
smbserver.py used for file transfer in a lab would fire them. The same NTLM logons to an internal file server left
Suricata silent; legitimate SMB to cloud file shares (Azure Files) or partner networks fires it.

**Evasions.** MMT and Snort miss Responder (random challenge by default), a modified impacket and a real Windows or
Samba share used as the capture server; this is the largest generalisation risk of the group. Suricata misses an
attacker SMB server with an internal address. All miss WebDAV, HTTP or LDAP forced authentication and Kerberos.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1187/ — Forced Authentication: SMB/WebDAV authentication to an attacker server to collect NTLM hashes
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/smbserver.py — fixed default challenges of the impacket SMB server
- Attack: https://raw.githubusercontent.com/lgandx/Responder/master/Responder.conf — Challenge = Random (default)
- Attack: https://raw.githubusercontent.com/lgandx/Responder/master/servers/SMB.py — Responder uses RandomChallenge(), so it is not covered by 362
- Attack: https://github.com/sinnaj-r/NTLMssp-Extract — offline extraction of NetNTLMv2 from captured NTLMSSP messages
- Detection: https://rules.evebox.org/pub/et/open/2044665 — ET INFO Outbound SMB NTLM Auth Attempt to External Address
- Detection: https://attack.mitre.org/techniques/T1187/ — monitor SMB traffic to unexpected hosts and outbound authentication

**References.**
- ATT&CK: T1187 https://attack.mitre.org/techniques/T1187/ — Forced Authentication
- CAPEC: none found — searched: fetch_intel.py T1187 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (NTLM behaviour by design, no vulnerability)

### Rules 363, 1091325, 1091326, 1091327, 1091328, 1092320 and 1092321 — T1204.001 User Execution: Malicious Link (wget download)

**Attack.** A user, or a lure or dropper, runs GNU Wget on a malicious link. Wget fetches a Windows or Linux executable
(or script) from the attacker's server over cleartext HTTP, and running it is the user-execution step.

**Signal.** HTTP. The request carries Wget's default User-Agent "Wget/VERSION" (BusyBox sends "Wget"). MMT: the request
URI path ends in an executable or script extension (.exe, .dll, .scr, .msi, .bat, .ps1, .vbs, .hta, .jar, .sh, .elf,
.bin). Snort and Suricata: the response body starts with an executable magic, "MZ" (PE) or 0x7f "ELF". Distinctive
because Wget mostly fetches pages, archives and documents, and browsers and package managers use their own User-Agents.

**Rule logic.** MMT 363: one event per HTTP request with a Wget/ User-Agent and a URI path (before any query) ending in
a listed extension. Snort 1091325 (MZ) and 1091326 (ELF): helpers 1091327 and 1091328 (flowbits:noalert) set us26.wget
on a request whose User-Agent starts with "Wget"; the checker on the response (to_client) requires the flowbit and
file_data starting with the magic; any port. Suricata 1092320: helper 1092321 (noalert) sets g3.wget.request on
http.user_agent starting "Wget/"; 1092320 on the response needs the flowbit and file.data matching ^(MZ|\x7fELF).

**Look-alikes.** Admins, installers and CI scripts fetching install.sh scripts or ELF/PE tools with wget fire the rules.
Wget fetching HTML, tar.gz and PDF, curl fetching the same .exe and a browser User-Agent fetching the same ELF stayed
silent.

**Evasions.** HTTPS links (the dataset's protocol label is only "TCP"), wget -U with a browser User-Agent, curl,
PowerShell or a browser instead of Wget, archives instead of bare executables, compressed or chunked bodies the engine
cannot decode, and for MMT a URI without a telling extension (/download?id=1).

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1204/001/ — Malicious Link: following a link that downloads and runs code
- Attack: https://raw.githubusercontent.com/mirror/wget/master/src/http.c — GNU Wget User-Agent "Wget/%s"
- Attack: https://www.gnu.org/software/wget/manual/wget.html — Wget identifies as "Wget/version"
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — Wget User-Agent payload download rules (2019747, 2030244)
- Detection: https://attack.mitre.org/techniques/T1204/001/ — monitor web traffic for downloads of executables following link clicks

**References.**
- ATT&CK: T1204.001 https://attack.mitre.org/techniques/T1204/001/ — User Execution: Malicious Link; T1204 https://attack.mitre.org/techniques/T1204/ — User Execution
- CAPEC: none found — searched: fetch_intel.py T1204.001 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (social engineering, no vulnerability)

### Rules 364, 365, 1091320, 1091321, 1091322, 1092330, 1092331 and 1092332 — T1210 Exploitation of Remote Services, FTP (Metasploit vsftpd 2.3.4 backdoor, ProFTPD mod_copy and 1.3.3c backdoor)

**Attack.** The dataset says "Remote code execution exploiting an FTP server vulnerability" with Metasploit, without
naming the module. The unix/ftp RCE modules each trigger their flaw with one control-channel command:
vsftpd_234_backdoor sends a USER name ending in ":)" to the backdoored vsftpd 2.3.4 tarball (CVE-2011-2523), which opens
a root shell on TCP 6200; proftpd_modcopy_exec uses unauthenticated SITE CPFR /proc/self/cmdline and SITE CPTO of
ProFTPD 1.3.5 mod_copy (CVE-2015-3306) to write PHP code into the web root; proftpd_133c_backdoor sends "HELP
ACIDBITCHEZ" to the backdoored ProFTPD 1.3.3c tarball for a root shell.

**Signal.** FTP control channel, client to server: a USER line whose argument ends in ":)"; a SITE CPFR or SITE CPTO
line (Suricata also requires "/proc/self/" or PHP code in the path); the line "HELP ACIDBITCHEZ". Distinctive because
user names never contain a smiley, ordinary clients never send mod_copy commands, and no help topic has that name.

**Rule logic.** MMT 364: one event, an FTP USER command containing ":)"; 365: one event, a SITE CPFR or SITE CPTO
command; one alert per command, TCP 21. Snort 1091320 (content "USER " depth 5, ":)" and a pcre anchoring it at the end
of the line), 1091321 (pcre ^SITE\s+CP(FR|TO)\s) and 1091322 ("HELP" then ACIDBITCHEZ within 12), all on port 21.
Suricata 1092330 (raw TCP to port 21, same USER pcre), 1092331 ("HELP ACIDBITCHEZ" on any port) and 1092332 (SITE
CP(FR|TO) with /proc/self/ or PHP code, any port); raw TCP because Suricata 7.0.17 labels a session ftp only when it
opens with a known command, and these open with HELP or SITE.

**Look-alikes.** Normal logins, LIST, RETR, SITE CHMOD, HELP and HELP SITE against a real ProFTPD, and an 8-try brute
force, stayed silent. Legitimate mod_copy use fires 365 and 1091321 (not 1092332 unless the path reads /proc/self or
holds PHP code).

**Evasions.** Other Metasploit FTP exploits (buffer overflows in Windows FTP servers) have no fixed trigger and are
missed; which module the dataset used is unknown. FTPS hides all rules; FTP on another port evades the port-21 rules;
mod_copy with other paths evades 1092332.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- Attack: https://www.cve.org/CVERecord?id=CVE-2011-2523 — vsftpd 2.3.4 backdoor shell on 6200/tcp
- Attack: https://www.cve.org/CVERecord?id=CVE-2015-3306 — ProFTPD mod_copy SITE CPFR/CPTO
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/unix/ftp/vsftpd_234_backdoor.rb — USER name ending in ":)", then connect to 6200
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/unix/ftp/proftpd_modcopy_exec.rb — SITE CPFR /proc/self/cmdline, SITE CPTO with a PHP payload
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/unix/ftp/proftpd_133c_backdoor.rb — HELP ACIDBITCHEZ
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET EXPLOIT VSFTPD Backdoor User Login Smiley (2013188) and ProFTPD Backdoor ACIDBITCHEZ (2011994), both disabled; none for mod_copy

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- CAPEC: none found — searched: fetch_intel.py T1210 --capec (MITRE CAPEC STIX bundle)
- CVE: CVE-2011-2523 https://www.cve.org/CVERecord?id=CVE-2011-2523 — vsftpd 2.3.4 backdoor; CVE-2015-3306 https://www.cve.org/CVERecord?id=CVE-2015-3306 — ProFTPD 1.3.5 mod_copy SITE CPFR/CPTO

### Rules 366, 1091315, 1091316, 1092340, 1092341 and 1092342 — T1210 Exploitation of Remote Services, SMB (Metasploit EternalBlue, MS17-010)

**Attack.** Metasploit ms17_010_eternalblue opens an anonymous IPC$ session and sends an SMBv1 NT_TRANSACT request with
function 0 whose TotalDataCount announces an OS/2 FEA list larger than 0x10000 bytes (send_big_trans2), then sends the
rest of the list in TRANSACTION2_SECONDARY fragments; srv.sys overflows while converting the list (CVE-2017-0144).
Before that, Metasploit checks the target with a TRANSACTION PeekNamedPipe on FID 0 and knocks for the DoublePulsar
implant with TRANS2 SESSION_SETUP.

**Signal.** SMBv1 requests, client to server, TCP 445/139: NT_TRANSACT (0xA0) with Function 0 and TotalDataCount of
65536 or more; TRANSACTION2_SECONDARY (0x33), with DataCount of 4096 or more for Snort; TRANSACTION (0x25) with setup
0x0023 PeekNamedPipe on FID 0 and the name \PIPE\; TRANSACTION2 (0x32) with setup 0x000E SESSION_SETUP. Distinctive
because valid NT_TRANSACT functions are 1-8 and carry small data, real clients rarely use Trans2 Secondary and never in
4 KiB pieces, clients peek only pipes they opened, and TRANS2_SESSION_SETUP is reserved.

**Rule logic.** MMT 366: two events on one TCP connection, the NT_TRANSACT (function 0, TotalDataCount at least
0x10000), then a TRANSACTION2_SECONDARY within 10 s; one alert per pair. Snort 1091315: content "|FF|SMB|A0|" at offset
4, byte_test function = 0 at 73 and TotalDataCount at 44; 1091316: "|FF|SMB|33|" at offset 4 and byte_test DataCount >=
4096 at 47; one alert per message. Suricata alert smb: 1092340 (same NT_TRANSACT test), 1092341 (|ff|SMB|25|, |23 00 00
00| at 65, then \PIPE\) and 1092342 (|ff|SMB|32|, |0e 00| at 65); offsets assume each SMB message starts its own NetBIOS
record.

**Look-alikes.** NT_TRANSACT NOTIFY_CHANGE, RAP NetShareEnum, TRANS2 FIND_FIRST2 and Samba SMB1 logons stayed silent in
the labs. On the CSE-CIC-IDS2018 benign subset (section 6), Snort 1091315 and Suricata 1092340 fired on 435 flows and
Suricata 1092341 and 1092342 on 16,094 and 16,997: inbound probes to :445 from the Internet, probably real MS17-010
scanning in the benign capture.

**Evasions.** Variants that send the FEA list with another first command, several SMB messages packed in one segment
(shifted offsets), NT_TRANSACT split before the Function field, and other MS17-010 bugs (EternalRomance,
EternalChampion). SMB2-only or patched networks see none of it. All rules were proven on crafted traces only; Metasploit
versions differ in framing.

**Sources.**
- Attack: https://www.cve.org/CVERecord?id=CVE-2017-0144 — SMBv1 remote code execution (EternalBlue)
- Attack: https://raw.githubusercontent.com/rapid7/metasploit-framework/master/modules/exploits/windows/smb/ms17_010_eternalblue.rb — send_big_trans2 and 4096-byte TRANSACTION2_SECONDARY fragments
- Attack: https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/scanner/smb/smb_ms17_010.rb — PeekNamedPipe FID 0 probe, DoublePulsar TRANS2 SESSION_SETUP knock
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET EXPLOIT Possible ETERNALBLUE MS17-010 Heap Spray (2024217) and Exploit M3 (2024430)
- Detection: https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz — ET EXPLOIT ETERNALBLUE probe, M2/M3 and heap-spray rules

**References.**
- ATT&CK: T1210 https://attack.mitre.org/techniques/T1210/ — Exploitation of Remote Services
- CAPEC: none found — searched: fetch_intel.py T1210 --capec (MITRE CAPEC STIX bundle)
- CVE: CVE-2017-0144 https://www.cve.org/CVERecord?id=CVE-2017-0144 — SMBv1 remote code execution (EternalBlue); CVE-2017-0143 https://www.cve.org/CVERecord?id=CVE-2017-0143 — SMBv1 remote code execution, same bulletin

### Rules 367, 1091340 and 1092390 — T1482 Domain Trust Discovery (dsquery trustedDomain search over LDAP)

**Attack.** dsquery * -filter "(objectClass=trustedDomain)" (or AdFind, PowerView, ldapsearch) asks a domain controller
over LDAP for the trustedDomain objects under CN=System, which describe every trust of the domain.

**Signal.** LDAP over TCP 389 or 3268 (global catalog), client to server: a searchRequest whose filter is an equality
match of objectClass or objectCategory with the value "trustedDomain", BER-encoded as an OCTET STRING attribute followed
by 04 0d trustedDomain. Distinctive because normal directory clients search users, groups and computers, not trust
objects.

**Rule logic.** MMT 367: one event per LDAP segment carrying the objectClass/objectCategory = trustedDomain assertion
(case-insensitive). Snort 1091340: tcp to 389/3268, content "objectC" nocase then "|04 0d|trustedDomain" within 24
bytes. Suricata 1092390: tcp to 389/3268, content "trustedDomain" and a pcre for the BER attribute and value; raw TCP
because Suricata 7.0.17 has no LDAP parser.

**Look-alikes.** Trust-aware admin tools (Active Directory Domains and Trusts, AD sync tools, some SIEM collectors and
identity products) query trustedDomain and would fire. Ordinary user, group, OU, domain and RootDSE searches stayed
silent.

**Evasions.** ADSI tools such as dsquery often sign and seal LDAP with SASL (Kerberos) when asked or required by policy,
and LDAPS hides the filter: on a real Windows domain the rules may stay blind. Substring or presence filters
(objectClass=trusted*), nltest /domain_trusts (Netlogon RPC) and Get-ADTrust over ADWS (9389) are not covered.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1482/ — Domain Trust Discovery, dsquery * -filter "(objectClass=trustedDomain)"
- Attack: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/cc732952(v=ws.11) — dsquery * with an LDAP -filter
- Attack: https://learn.microsoft.com/en-us/windows/win32/adschema/c-trusteddomain — trustedDomain class
- Attack: https://www.rfc-editor.org/rfc/rfc4511.txt — SearchRequest, equalityMatch AttributeValueAssertion
- Detection: none found — searched: ET Open emerging-all.rules and 7.0.3 rules (trustedDomain), Snort 3 community rules, Stamus lateral ruleset (only Netlogon/LSA trust RPC)

**References.**
- ATT&CK: T1482 https://attack.mitre.org/techniques/T1482/ — Domain Trust Discovery
- CAPEC: none found — searched: fetch_intel.py T1482 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (discovery through LDAP, no vulnerability)

### Rules 368, 369, 1091310, 1091311, 1091312, 1092350 and 1092351 — T1569.002 System Services: Service Execution (PsExec)

**Attack.** Sysinternals PsExec copies PSEXESVC.exe to the ADMIN$ share of the target, creates and starts the PSEXESVC
service through the Service Control Manager RPC interface (MS-SCMR on \pipe\svcctl: ROpenSCManagerW, RCreateServiceW,
RStartServiceW), then talks to it over the PSEXESVC named pipes to run a command. impacket psexec/smbexec and Metasploit
psexec create a service the same way with other names.

**Signal.** SMB to TCP 445/139, client to server. The UTF-16LE name PSEXESVC (case-insensitive) in an SMB request:
CREATE of the binary, the pipe opens, or the CreateService service name; it is PsExec's default name and appears nowhere
else. And a DCE/RPC bind to svcctl 367abb81-9844-35f1-ad32-98f038001003 followed by a request with opnum 12
(RCreateServiceW); the UUID and opnum stay clear when the stub is sealed. Remote service queries are common, remote
service creation is rare.

**Rule logic.** MMT 368: one event per SMB segment to 445/139 carrying UTF-16LE PSEXESVC; 369: two events on one TCP
connection, the svcctl bind, then a request with opnum 12 or 24 (RCreateServiceA), bind kept 3600 s. Snort 1091310:
content "P|00|S|00|E|00|X|00|E|00|S|00|V|00|C|00|" nocase to 139/445; 1091311: helper 1091312 sets us26.svcctl on the
bind, the checker needs a request with opnum 12. Suricata 1092350: alert smb, dcerpc.iface
367abb81-9844-35f1-ad32-98f038001003 and dcerpc.opnum 12, 24, 44 or 45 (Suricata parses DCERPC on the svcctl pipe);
1092351: the UTF-16LE PSEXESVC content.

**Look-alikes.** Administrators using PsExec fire the name rules (policy-level detection). Software deployment tools
(SCCM client push, PDQ, some AV, backup or monitoring agents, sc \\host create) fire the service-creation rules. Service
listing and queries (net rpc service list against Samba, OpenSCManager, OpenService, QueryServiceStatus,
EnumServicesStatus) stayed silent.

**Evasions.** PsExec -r renames the service, binary and pipes: 368, 1091310 and 1092351 miss it, while 369, 1091311 and
1092350 still fire; impacket psexec uses random names. RCreateServiceA (24) or the WOW64 calls (44, 45) miss 1091311.
Service creation through WMI, scheduled tasks or the registry avoids svcctl. SMB3 encryption hides every rule; packet
privacy on svcctl does not.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1569/002/ — Service Execution through the service control manager, PsExec named as an example
- Attack: https://learn.microsoft.com/en-us/sysinternals/downloads/psexec — PsExec; -r names the remote service
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/impacket/dcerpc/v5/scmr.py — MS-SCMR UUID and opnums (RCreateServiceW 12, RStartServiceW 19)
- Attack: https://raw.githubusercontent.com/fortra/impacket/master/examples/psexec.py — PsExec-like service install over \pipe\svcctl
- Attack: https://hackthebox.com/blog/how-to-detect-psexec-and-lateral-movements — PSEXESVC service, binary and pipes
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET POLICY PsExec service created (sid 2010781, UTF-16 PSEXESVC)
- Detection: https://rules.emergingthreats.net/open/suricata-7.0/emerging-all.rules — ET EXPLOIT Suspicious SVCCTL CreateService Command via SMB
- Detection: https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz — Stamus MS-SCMR RCreateServiceW (opnum 12)

**References.**
- ATT&CK: T1569.002 https://attack.mitre.org/techniques/T1569/002/ — System Services: Service Execution; T1569 https://attack.mitre.org/techniques/T1569/ — System Services; T1021.002 https://attack.mitre.org/techniques/T1021/002/ — Remote Services: SMB/Windows Admin Shares
- CAPEC: none found — searched: fetch_intel.py T1569.002 --capec (MITRE CAPEC STIX bundle)
- CVE: none found — searched: cve.org via the ATT&CK page (documented administration interfaces, no vulnerability)

### Rules 370, 371, 1091330, 1091331, 1092301 and 1092302 — T1586.001 Compromise Accounts (THC Hydra web login brute force)

**Attack.** THC Hydra guesses web-application passwords with one candidate per request: http-post-form and http-get-form
replay the login form, http-get sends HTTP Basic credentials. The dataset files it under T1586.001 (Compromise
Accounts); the network behaviour is T1110.001 password guessing.

**Signal.** HTTP, client to server. Hydra's default User-Agent names the tool: "Mozilla/5.0 (Hydra)" for the form
modules, "Mozilla/4.0 (Hydra)" for Basic auth, "(Hydra Proxy...)" for proxy modules; no browser or library uses that
token. Independently of the header, a guessing run sends a password field many times a minute from one source, while a
person logs in once or retries two or three times.

**Rule logic.** MMT 370: one event per HTTP request whose User-Agent contains "(Hydra"; 371: a password parameter
(password=, passwd=, pass= or pwd=) in the request line or body, 10 distinct password values from one source to one
server in a 60 s tumbling window, one alert per pair and window (logic reused from pilot rule 275). Snort 1091330:
http_header:field user-agent containing "(Hydra"; 1091331: POST with "pass" in http_client_body, detection_filter by_src
count 10 seconds 10. Suricata 1092301: http.user_agent starting "Mozilla" and containing "(Hydra"; 1092302: POST with a
form field whose name contains "pass", detection_filter by_src 10 in 60 s.

**Look-alikes.** Human logins, typos, password-change forms and Basic-auth admin requests stayed silent. NAT gateways
aggregating many users, password managers and scripted logins faster than the threshold can reach the rate rules;
scanners reusing Hydra's string fire the User-Agent rules.

**Evasions.** Hydra's H=User-Agent override evades 370, 1091330 and 1092301, but not the rate rules. Guessing slower
than the threshold, rotating source addresses, password fields with other names (pwd=, p= for Snort and Suricata) and
JSON logins evade the rate rules. HTTPS hides all six.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1586/001/ — Compromise Accounts (dataset label)
- Attack: https://attack.mitre.org/techniques/T1110/001/ — password guessing
- Attack: https://raw.githubusercontent.com/vanhauser-thc/thc-hydra/master/hydra-http-form.c — default User-Agent "Mozilla/5.0 (Hydra)", one request per login/password pair
- Attack: https://raw.githubusercontent.com/vanhauser-thc/thc-hydra/master/hydra-http.c — "Mozilla/4.0 (Hydra)" for Basic auth
- Detection: https://rules.emergingthreats.net/open/snort-2.9.0/emerging-all.rules — ET SCAN Hydra User-Agent (2011497)
- Detection: https://attack.mitre.org/techniques/T1110/001/ — many failed authentication attempts from one source

**References.**
- ATT&CK: T1586.001 https://attack.mitre.org/techniques/T1586/001/ — Compromise Accounts: Social Media Accounts; T1586 https://attack.mitre.org/techniques/T1586/ — Compromise Accounts; T1110.001 https://attack.mitre.org/techniques/T1110/001/ — Brute Force: Password Guessing; T1110 https://attack.mitre.org/techniques/T1110/ — Brute Force
- CAPEC: CAPEC-49 https://capec.mitre.org/data/definitions/49.html — Password Brute Forcing
- CVE: none found — searched: cve.org via the ATT&CK page and tool sources (password guessing, no vulnerability)

## 1. What the published dataset contains (re-checked 2026-12-05)

- The DSpace item `f93a8df5-61ac-4c6e-9902-cb0a930fa2d2` still has one data bitstream, `NetworkEnterprise-US26.tar.gz`,
  2,063,806,788 bytes. The item was last modified 2026-09-10.
- The archive downloaded again on the DGX on 2026-12-05 has sha256
  `dbcfafe29332185182c2585ab5d1a3b4e13467ecfbeda08592422e491eba87cb`, the same as the pilot's. It holds 6 pcaps, all in
  `attacks/pcaps/cic2018/`, and no `snort/` directory.
- A web search found no other copy.
- So the issue's first acceptance criterion ("at least 20 techniques evaluated") is met for rule writing but not for
  scoring. The user chose this route at the dataset-gap checkpoint: write the batch-2 rules blind now, and score them when
  the authors provide the captures. A draft request to the authors was prepared but not sent.

## 2. Technique selection (21 techniques, 41 captures)

The batch takes every RS3 gap from the issue first, then adds techniques to cover more tactics:

- **RS3 misses (no pcap detected by Talos + ET Open default):** T1033, T1070, T1133, T1176, T1187, T1204, T1557, T1565.
- **RS3 partial:** T1048, T1210 (FTP and SMB captures; the HTTP capture was in the pilot), T1219, T1498 (UDP, DNS, Chargen
  and ICMP captures; the HTTP and TCP floods were in the pilot), T1499 (all ten captures), T1595.
- **Spread across tactics:**
  - command and control: T1071.004 dnscat2, T1205.001 port knocking, T1571 SSH on port 2200;
  - credential access: T1003.006 DCSync;
  - discovery: T1482 LDAP trust discovery;
  - execution and lateral movement: T1569.002 PsExec;
  - resource development: T1586.001 Hydra web brute force.

All 41 captures, with the dataset metadata the writers were given, are in `evidence/selection.tsv`. The writers worked in
three groups (G1: T1498/T1499 DoS; G2: network, C2 and recon; G3: Windows, AD and applications), one writer per engine and
group, nine writers in all.

**No network signal (no rule in any engine):**
- **T1070.005, `net use /delete`:** on the wire it is an ordinary SMB2 TREE_DISCONNECT/LOGOFF, the same as every normal
  share close.

**No rule in some engines:**
- **T1133, OpenVPN with stolen credentials:** no MMT or Snort rule. The credentials and the device identity travel inside
  TLS, so the session looks like legitimate VPN use. Suricata's 1092207/1092208 only show that OpenVPN is in use; they are
  kept as a presence signal and named as such.
- **T1176, browser extension:** no MMT rule. No extension, endpoint or request format is known for the dataset's tool.
  Snort and Suricata modelled one of the two public projects with that name.
- **T1499.002 TCP2, RST injection:** no MMT rule. A forged RST looks the same as a real one. Snort and Suricata use RST
  rate rules.
- **T1557.003, the rogue-server half:** no Snort or Suricata rule, because telling a rogue DHCP server from the real one
  needs a learned baseline. MMT 350 does it statefully. All three engines detect the DHCPig starvation half.

## 3. Setup on the DGX and the arm64 reproduction gate

| Engine | Image (arm64) | Version |
|---|---|---|
| Snort 3 | `snort-rule-generator/snort:3.7.3.0` (pinned alpine build of the skill) | 3.7.3.0 |
| Suricata 7 | `jasonish/suricata:7.0.17@sha256:6f915ca6…` | 7.0.17 |
| Snort 2 (pilot ET re-run only) | `attack-us26/snort2:2.9` (pilot `snort2.Dockerfile`) | 2.9.20 |
| MMT | `attack-us26-b2/mmt:1.2.20` | MMT-Security 1.2.20 (a78a4fd) with MMT-DPI 1.10.3 (6a0afb46) |

The host details, image ids, wrapper scripts and writer recipe are in `evidence/arm64-repro/dgx-setup.md`, and the
evaluation's versions and script diffs in `evidence/versions.md`. MMT ran only inside its container, and nothing was
built or run on macOS.

**Gate.** Before any batch-2 number was taken, the pilot's seven rulesets were re-run on the 6 pilot pcaps on the DGX. The
ET Open baselines used the pilot's own ET Open 11346 tarballs, with identical sha256. The results
(`evidence/arm64-repro/repro.md`):
- **Every detected/not-detected verdict is identical**, and so is `table4_compare.csv`.
- 37 of 42 per-sid count files are identical.
- The 5 that differ come from threshold rules (Suricata `threshold`/`detection_filter`) and one pcre-only Snort 2 rule
  in `emerging-deleted`. Same-host re-runs vary in the same way, so the differences are run-to-run nondeterminism, not
  arm64.
- Snort 3 and MMT are exact.

The gate found a bug on main, fixed in this PR: since #128, `snort.sh` writes `-k "$ck"`, so the pilot `run_one.sh`
could no longer find the replay line it patches ("snort.sh replay line not found"). The two-line fix is in
`examples/2026-12-02-attack-us26/evidence/scripts/run_one.sh`.

## 4. Rules per capture next to the paper's Table 4

The paper columns are the technique's Table 4 cells: ● every pcap detected, ○ none, k/n partly. Rule ids in the Snort and
Suricata columns are alerting sids only; flowbits helpers are left out. "—" means no rule. The batch-2 detection columns
(detected yes/no per engine, Type-P flow recall) **cannot be filled until the captures are published**, so they are left
out rather than shown empty. The scorer, `evidence/scripts/score.py` from the pilot, already handles all 110 flow
CSVs (`flows_profile.tsv`).

| Capture | Tactic | RS3 status | RS1 | RS2 | RS3 | RS4 | RS5 | RS6 | MMT | Snort 3 | Suricata 7 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T1003.006-OS_Credential_Dumping-DCERPC | Credential Access | RS3 hit | ● | ○ | ● | ● | ● | ● | 360 | 1091301 | 1092360 |
| T1033-System_Owner-DCERPC | Discovery | RS3 miss | ○ | ○ | ○ | ● | ● | ● | 361 | 1091305, 1091306 | 1092370, 1092371 |
| T1048.003-Exfiltration_Over_Alternative_Protocol-ICMP | Exfiltration | RS3 partial 1/2 | 1/2 | ○ | 1/2 | ● | ● | ● | 341 | 1091203 | 1092203 |
| T1048.003-Exfiltration_Over_Alternative_Protocol-TCP | Exfiltration | RS3 partial 1/2 | 1/2 | ○ | 1/2 | ● | ● | ● | 340 | 1091201 | 1092201 |
| T1070.005-Indicator_Removal-SMB | Defense Evasion | RS3 miss | ○ | ○ | ○ | ○ | ● | ● | — | — | — |
| T1071.004-Application_Layer_Protocol-DNS | Command and Control | RS3 hit | ● | ○ | ● | ● | ● | ● | 342, 343 | 1091205, 1091206 | 1092205, 1092206 |
| T1133-External_Remote_Services | Initial Access | RS3 miss | ○ | ○ | ○ | ● | ● | ● | — | — | 1092207, 1092208 |
| T1176-Browser_Extensions-HTTP | Persistence | RS3 miss | ○ | ○ | ○ | ● | ● | ● | — | 1091345 | 1092310, 1092311, 1092312 |
| T1187-Forced_Authentication-SMB1 | Credential Access | RS3 miss | ○ | ○ | ○ | ● | ● | ● | 362 | 1091335 | 1092381, 1092382 |
| T1187-Forced_Authentication-SMB2 | Credential Access | RS3 miss | ○ | ○ | ○ | ● | ● | ● | 362 | 1091335 (shared with SMB1) | 1092380, 1092382 (shared with SMB1) |
| T1204.001-User_Execution-TCP | Execution | RS3 miss | ○ | ○ | ○ | ○ | ● | ● | 363 | 1091325, 1091326 | 1092320 |
| T1205.001-Traffic_Signaling-TCP | Command and Control | RS3 hit | ● | ○ | ● | ● | ● | ● | 345 | 1091209 | 1092209 |
| T1210-Exploitation_of_Remote_Services-FTP | Lateral Movement | RS3 partial 2/3 | 2/3 | 1/3 | 2/3 | ● | ● | ● | 364, 365 | 1091320, 1091321, 1091322 | 1092330, 1092331, 1092332 |
| T1210-Exploitation_of_Remote_Services-SMB | Lateral Movement | RS3 partial 2/3 | 2/3 | 1/3 | 2/3 | ● | ● | ● | 366 | 1091315, 1091316 | 1092340, 1092341, 1092342 |
| T1219-Remote_Access_Software-TCP | Command and Control | RS3 partial 1/2 | 1/2 | ○ | 1/2 | 1/2 | ● | ● | 346, 348 | 1091211 | 1092212 |
| T1219-Remote_Access_Software-UDP | Command and Control | RS3 partial 1/2 | 1/2 | ○ | 1/2 | 1/2 | ● | ● | 347, 348 | 1091212, 1091213 | 1092213 |
| T1482-Domain_Trust_Discovery-LDAP | Discovery | RS3 hit | ● | ○ | ● | ● | ● | ● | 367 | 1091340 | 1092390 |
| T1498.001-Network_Denial_of_Service-UDP | Impact | RS3 partial 3/8 | 3/8 | 2/8 | 3/8 | ● | ● | ● | 320 | 1091101 | 1092101 |
| T1498.001-Network_Denial_of_Service-UDP1 | Impact | RS3 partial 3/8 | 3/8 | 2/8 | 3/8 | ● | ● | ● | 321, 320 | 1091102 | 1092102 |
| T1498.001-Network_Denial_of_Service-UDP2 | Impact | RS3 partial 3/8 | 3/8 | 2/8 | 3/8 | ● | ● | ● | 321, 320 | 1091102 (shared with UDP1) | 1092103 |
| T1498.002-Network_Denial_of_Service-Chargen | Impact | RS3 partial 3/8 | 3/8 | 2/8 | 3/8 | ● | ● | ● | 323 | 1091110 | 1092105 |
| T1498.002-Network_Denial_of_Service-DNS | Impact | RS3 partial 3/8 | 3/8 | 2/8 | 3/8 | ● | ● | ● | 322 | 1091112 | 1092104 |
| T1498.002-Network_Denial_of_Service-ICMP | Impact | RS3 partial 3/8 | 3/8 | 2/8 | 3/8 | ● | ● | ● | 324 | 1091111 | 1092106 |
| T1499.001-Endpoint_Denial_of_Service-TCP1 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 325 | 1091121 | 1092107 |
| T1499.001-Endpoint_Denial_of_Service-TCP2 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 325 | 1091120 | 1092108 |
| T1499.001-Endpoint_Denial_of_Service-TCP3 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 326 | 1091120 (shared with TCP2) | 1092109 |
| T1499.002-Endpoint_Denial_of_Service-DHCP | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 329 | 1091132 | 1092112 |
| T1499.002-Endpoint_Denial_of_Service-TCP1 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 330 | 1091133 | 1092113 |
| T1499.002-Endpoint_Denial_of_Service-TCP2 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | — | 1091134 | 1092114 |
| T1499.002-Endpoint_Denial_of_Service-TCP3 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 327 | 1091130 | 1092110 |
| T1499.002-Endpoint_Denial_of_Service-TCP4 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 328 | 1091131 | 1092111 |
| T1499.003-Endpoint_Denial_of_Service-HTTP1 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 332 | 1091140 | 1092115 |
| T1499.003-Endpoint_Denial_of_Service-HTTP2 | Impact | RS3 partial 6/10 | 5/10 | 2/10 | 6/10 | 7/10 | ● | ● | 332 | 1091141 | 1092116 |
| T1557.003-Adversary-in-the-Middle-DHCP | Credential Access | RS3 miss | ○ | ○ | ○ | ● | ● | ● | 349, 350 | 1091215 | 1092214 |
| T1565.002-Data_Manipulation-UDP | Impact | RS3 miss | ○ | ○ | ○ | ● | ● | ● | 351 | 1091217 | 1092215 |
| T1569.002-System_Services-SVCCTL | Execution | RS3 hit | ● | ● | ● | ● | ● | ● | 368, 369 | 1091310, 1091311 | 1092350, 1092351 |
| T1571-Non-Standard_Port-SSH | Command and Control | RS3 hit | ● | ○ | ● | ● | ● | ● | 352 | 1091219 | 1092216 |
| T1586.001-Compromise_Accounts-HTTP | Resource Development | RS3 hit | ● | ● | ● | ● | ● | ● | 370, 371 | 1091330, 1091331 | 1092301, 1092302 |
| T1595.002-Active_Scanning-TCP | Reconnaissance | RS3 partial 2/3 | 2/3 | 2/3 | 2/3 | ● | ● | ● | 353, 354 | 1091221, 1091222 | 1092217, 1092218 |
| T1595.003-Active_Scanning-HTTP1 | Reconnaissance | RS3 partial 2/3 | 2/3 | 2/3 | 2/3 | ● | ● | ● | 355 | 1091223, 1091224 | 1092219, 1092220, 1092222 |
| T1595.003-Active_Scanning-HTTP2 | Reconnaissance | RS3 partial 2/3 | 2/3 | 2/3 | 2/3 | ● | ● | ● | 355, 356 | 1091225, 1091224 (shared with HTTP1) | 1092221, 1092223 |

How each rule works, what evidence backs it (lab capture with the real tool, source-faithful emulator, or crafted trace),
its look-alikes and its evasions are in the rule headers and `rulegen/<engine>-<group>.md`.

**Evidence strength.**
- **Real tools in a lab:** hping3, nmap, dirb, gobuster, dnscat2, dnschef, knockd, DHCPig, OpenSSH, OpenVPN,
  Hydra, wget, slowloris, slowhttptest, GoldenEye and ProFTPD.
- **Emulators** built from the tool's source: LOIC, dnsdrdos, HULK and Caldera's FTP ability.
- **Crafted traces** that carry the on-the-wire markers but no working exploit or credential material: the
  Windows/AD techniques (DCSync, qwinsta/quser, PsExec, EternalBlue, forced authentication in some engines) and
  TeamViewer. Writers were told not to build working offensive labs. Rules that rest only on crafted traces are PARTIAL
  under the skills' status rules. Section 4.1 replaces most of the Windows-protocol crafted evidence with real traffic.

### 4.1 Linux-only real-protocol refresh (2026-12-06)

After the first run, the crafted-only evidence was replaced with real protocol traffic wherever open-source Linux tools
can produce it (`lab/shared/README.md`, `MANIFEST.tsv`). Everything ran in cyberlab v1.8.0 (123cef8, the current
main) on the DGX. No Windows host was needed.

- **samba-ad:** a Samba 4.19.5 AD domain controller (synthetic realm LAB.TEST) with impacket 0.12.0 clients. Both tool
  versions fall inside the US26 collection period (2024-01 to 2026-05). The modes:
  - DCSync: a sealed DRSUAPI GetNCChanges request;
  - PsExec: SVCCTL OpenSCManager (opnum 15) and CreateService (opnum 12) carrying `PSEXESVC`;
  - qwinsta: an `LSM_API_service` pipe open;
  - trust discovery: cleartext and GSSAPI-sealed LDAP;
  - share removal;
  - benign domain activity.
  Samba refuses some of these requests, but the client requests the rules key on are real.
- **forced-auth:** smbclient authenticating to impacket's `smbserver.py` with its stock 0xAA×8 challenge, a fixed
  `1122334455667788` challenge (SMB2 and SMB1) and a random challenge. It runs both inside one subnet and from an
  RFC 1918 client to a public-looking capture server.
- **loic:** cyberlab's clean-room LOIC reimplementation (tcp, udp, http, benign).
- **Default benign set:** cyberlab's 8 `benign-noise` scenarios, run once and replayed against every rule in every engine.

**Results** (`rulegen/{mmt,snort,suricata}-refresh.md`):
- **Real attack traffic:** every DCSync, PsExec, qwinsta, trust-discovery, forced-authentication and LOIC-UDP rule fires
  on its real trace.
- **Benign traffic:** no rule fires on any benign trace, and every rule gives 0 alerts on all 8 default benign scenarios.
- **Expected misses:**
  - the sealed LDAP search (all engines);
  - the random-challenge capture server (MMT 362 and Snort 1091335, which key on fixed challenges);
  - unsealed DCSync (Samba refuses it, so it never reaches the wire).
- **Four rules were revised** because real traffic showed gaps:
  - MMT 361, Snort 1091306 and Suricata 1092371 (qwinsta) now match the `LSM_API_service` pipe-open request, since
    Samba refuses the pipe before the bind. Snort helper 1091308 and Suricata helper 1092373 were dropped.
  - MMT 362 now matches impacket's real challenge values (0xAA×8 and `1122334455667788`) as well as 0x41×8.
  - These revisions were made on lab traffic only, never on dataset or benign-subset traffic.
- **One rule added (2026-12-06):** Suricata 1092382 flags an SMB NTLM challenge carrying a fixed capture-tool value
  (0xAA×8 stock impacket `smbserver.py`, `1122334455667788`, 0x41×8), with no address condition. Suricata
  1092380/1092381 need traffic from a private host to an outside server; this rule does not.
  - It fires on all 5 fixed-challenge lab traces and on the real impacket captures.
  - It gives 0 on random-challenge, on every benign lab trace and the default benign set, on the CSE-CIC-IDS2018 subset
    (no FP flow, so the Suricata FPR is unchanged) and on the 6 published pcaps.
  - Details are in `rulegen/suricata-refresh.md`.
- **Still crafted-only:** EternalBlue (it needs exploit code), TeamViewer (proprietary), the legacy session-enumeration
  interface rules (1091305, 1092370), and the FTP exploit and browser-extension captures.

## 5. Combined load and cross-fire (`evidence/crossfire/`)

**Combined load.**
- **Snort 3:** all 53 rules load in one configuration, with no duplicate sid. The lint warns that 1091110 has no
  detection option (only a port plus `detection_filter`) and that 8 rules have no fast pattern.
- **Suricata:** all 60 rules load, none fails (61 with 1092382, added after the re-run; section 4.1).
- **MMT:** all 40 XML rules compile with `-Werror`, and one `mmt_sec_standalone` run loads them all.

**Cross-fire.** The 2026-12-06 re-run (`evidence/refresh-diff.md`) ran each full ruleset on all 321 lab traces (264
from batch 2, including the 28 real-protocol traces of section 4.1, and 57 from the pilot labs) with checksums off: 963
replays, all rc=0. The 12 new benign traces add no hit. Every alerting rule fired at least once. Rules that fire on another writer's benign trace are worth
fixing before scoring:

- **DNS spoof rules:** Suricata 1092215 and MMT 351 match ordinary local resolvers (dnsmasq TTL-0 answers) on 5–6 benign
  DNS traces. Snort 1091217 stays silent because it also requires an EDNS query.
- **SYN-flood rules:** Suricata 1092107/1092108 fire on every pilot T1046 port scan (787–924 alerts each) and on a 600-packet
  benign burst. Suricata 1092113 (SYN-ACK, 200 alerts) and MMT 330 and 332 (1 alert each) also fire on that burst.
- **404-burst rules:** Suricata 1092222/1092223 and MMT 355 fire on a browser burst and on the pilot's port-scan
  benign trace. Snort 1091224 fires only on the port-scan benign trace.
- **Single false positives:** Snort 1091340 on a cleartext LDAP benign trace, Snort 1091203 on a custom-payload ping
  trace, Snort 1091209 on a web trace on port 9000, and MMT 345 on a knock look-alike.

The rules are left as written. Changing them now, after seeing other labs' traces, would be tuning; the findings go to
the skills instead (section 8).

## 6. False positives on the CSE-CIC-IDS2018 benign subset (`evidence/fp/`)

The subset and its manifests are the pilot's (`examples/2026-12-02-attack-us26/evidence/fp-subset/`): Wednesday
2018-02-14, 204 hosts, 204 captures, 4,259,831 one-way flows (2,230,228 two-way). It was copied to the DGX, and all 204
sha256 matched. Every alert counts as a false positive. Metrics are defined as in the paper and the pilot: FPR per
one-way flow, with the two-way figure alongside. All 612 replays exited 0. The rule hashes were checked again at the end
of the run.

| Ruleset | FP flows | FPR (one-way) | FPR (two-way) | Raw alerts | Distinct sids | Pilot ruleset FPR |
|---|---:|---:|---:|---:|---:|---:|
| MMT (batch 2) | 71 | 0.0000167 | 0.0000314 | 430 | 5 | 0.0000007 |
| Snort 3 (batch 2) | 711 | 0.000167 | 0.000319 | 2,712 | 2 | 0.0112 |
| Suricata 7 (batch 2) | 39,522 | 0.00928 | 0.0177 | 48,748 | 13 | 0.000415 |
| ET Open default, Snort 2 (pilot) | | 0.135 | | | | |
| ET Open max, Snort 2 (pilot) | | 0.376 | | | | |

These are the 2026-12-06 numbers with the revised rules. Snort and MMT are identical to the first run. Suricata's drop of
1,218 FP flows is run-to-run variance in its `detection_filter` rules: a control run of the unchanged 2026-12-05 rules
gave 39,601 FP flows (`evidence/refresh-diff.md`).

Top rules by FP flows (`fp/per_sid.csv`; the readings come from alert direction and ports):

- **Suricata 1092342 and 1092341, MS17-010 DoublePulsar knock and PeekNamedPipe check:** 16,997 and 16,094 FP flows,
  about 33k of Suricata's 39.5k. These are inbound probes to :445 from the Internet. By the benchmark's definition they
  are false positives, but they are probably real MS17-010 scanning that the benign capture happens to contain. Snort
  1091315 and Suricata 1092340 (EternalBlue NT_TRANS framing) fire on 435 flows of the same kind.
- **Suricata 1092107 and 1092108, SYN flood:** about 2.0k FP flows each, from Internet SYN scanners (mostly to :3128).
- **Suricata 1092104, DNS reflection:** 3,542 FP flows of ordinary resolver answers between private hosts. A genuine
  false positive; the threshold is too low for a busy resolver.
- **Snort 1091203, Suricata 1092203 and MMT 341, ICMP exfiltration:** 276, 230 and 48 FP flows of inbound pings with
  non-standard payloads.
- **MMT:** 320 (UDP flood, 2 flows of RDP over UDP), 332 (HTTP flood, 14), 345 (knock, 5) and 350 (rogue DHCP, 2).

**MMT message size.** With all 40 rules loaded and `input.max_message_size 32824` (the pilot's value), MMT dropped
102,914 oversized reports on this subset, against 569 for the pilot's 14 rules. A re-run with 262144 gave identical
counts (`fp/mmt_msgsize262144_*.csv`), so the MMT figures are not lower bounds this time.

**FTTAR and GM** (`FP / TP`, `√(TPR·(1−FPR))`) are left empty in `fp/summary.csv`: there are no batch-2 true
positives until the captures exist.

## 7. The six available pcaps (`evidence/pilot-pcaps/`)

The 6 published pcaps belong to pilot techniques. The batch-2 rules were replayed on them with the pilot harness anyway,
as a cross-capture check. Their hits are not batch-2 detections:

- **T1210 HTTP (DVWA brute force + web attacks):** Suricata 1092302 (Hydra-style login brute force, written for
  T1586.001) fires 6,005 times, with strict recall 229 of 260 Type-P pairs (6,080 and 220 on 2026-12-05: `detection_filter` run-to-run variance). MMT 371 (distinct-password brute force)
  fires 125 times, 123 of 260.
- **T1498.001 HTTP flood and TCP flood:** Suricata's SYN-flood (1092107/1092108) and SYN-ACK (1092113) rules fire on
  both; the HTTP-flood rules (1092115/1092116) fire only on the TCP flood. Strict recall is 0.40 (HTTP) and 0.90 (TCP).
  These pcaps belong to T1498, a batch-2 technique, but not to the captures the writers targeted.
- **T1046, T1190, T1203:** no batch-2 rule fires. No batch-2 Snort rule fires on any of the 6 pcaps.

## 8. Findings for the skills and the harness

- **Checksums.** Lab captures from cyberlab carry offloaded (unset) TCP checksums. Snort and Suricata drop those packets
  under their default checksum mode, so every lab test and replay needs `-k none`. The `snort.sh` and `suricata.sh`
  in this checkout default to `--checksum none`.
- **DPI gaps (MMT).** MMT-DPI 1.10.3 exposes no message fields for SMB, DCERPC, LDAP or DHCP, and no field for the
  TeamViewer or SSH payloads, so several rules parse raw payload bytes. The DPI requests are written in
  `lab/mmt/*/dpi-requests/` and `lab/mmt/G1/dpi-request-329-dhcp-fields.md`; none was filed.
- **Engine parser limits.** Snort 3.7.3.0's `dce_iface`/`dce_opnum` miss DCE/RPC requests with packet privacy (auth
  level 6, which DCSync uses). Suricata 7.0.17 parses DCERPC inside SMB only for a fixed list of pipe names, does not
  parse FTP sessions that start with HELP or SITE, and has no LDAP parser. The rules read the unencrypted RPC headers or
  raw bytes instead.
- **Encrypted transports defeat several rules.** `dsquery` signs and seals LDAP by default, so the trust-discovery rules
  (MMT 367, Snort 1091340, Suricata 1092390) will likely miss the dataset capture. The wget rules cannot see HTTPS.
- **Default benign set.** The writers could not run cyberlab's `benign-noise` set (12–15 containers against a cap of 3).
  The refresh ran it once and replayed every rule against it: 0 alerts in all three engines (section 4.1).
- **Harness.** The pilot's `run_one.sh` is fixed here (section 3). One known race remains: parallel lanes regenerate
  `.snort-att.sh` through the same temporary file, so start lanes one at a time or run that step once first.

## 9. Fairness

- **What the writers got.** Each writer got only the technique ids and the metadata line of each capture from
  `Attack_pcaps.csv` (attack, protocol, tool). They worked from ATT&CK pages fetched in the run with `fetch_intel.py`,
  tool sources and docs, RFCs and public rule sets.
- **What they tested on.** Only traffic they generated themselves in cyberlab labs or with crafted traces on the DGX.
- **What they could not reach.** `~/datasets/attack-us26` and the reproduction directory were `chmod 000` while the
  writers worked. No writer opened dataset pcaps, flow CSVs, CSE-CIC-IDS2018 data or the paper's per-technique tables.
- **Incidents.** Two writers briefly copied other writers' rule files into their DGX work directories.
  - The Suricata G2 writer linted them in one lint loop by accident, did not read them and deleted them (`rulegen/suricata-G2.md`).
  - The MMT G2 writer loaded them in one test run, saw only the file names and that two of them fired on its nmap and dirb
    traces, did not read their contents and deleted them before its final runs. It said so in its final summary; the note
    is added to `rulegen/mmt-G2.md`.
  - Some directory listings showed the names of other writers' directories.
- **Rules unchanged after evaluation.** No rule changed after the cross-fire, the FP run or the 6-pcap replay.
- **Re-running.** Rules changed in response to the findings above must be scored as a new run on the batch-2 captures.
  They must not be tuned on those captures.

## 10. Acceptance criteria (issue #91)

| Criterion | Status | Evidence |
|---|---|---|
| Bundle with report, rules per technique (MMT, Snort 3, Suricata 7), evidence, reproduction; no dataset pcaps or flow CSVs | pass | this bundle; lab pcaps are writers' own traffic (< 1 MB each, SHA256SUMS); third-party tool sources not vendored (`lab/snort/G1/*/generator-image/src/SOURCES.md`) |
| ≥ 20 techniques evaluated, choice explained, no-signal techniques listed | partial | 21 techniques / 41 captures selected and rules written (section 2); **scoring blocked**: none of the 41 captures is in the published archive |
| Per-technique table: detected per engine and Type-P recall next to Table 4 | partial | section 4 has rules per capture next to Table 4; detection and recall columns need the captures |
| ET Open default/max re-run reproduces the paper (or differences explained) | pass for the 6 published pcaps | pilot `table4_compare.csv`; reproduced bit-for-bit in verdicts on arm64 (`evidence/arm64-repro/`) |
| FPR and FTTAR on a documented CSE-CIC-IDS2018 benign subset, GM/FTTAR definitions | partial | FPR per engine and per sid (section 6); FTTAR and GM need TPs from the missing captures |
| Rules not developed on the dataset pcaps (stated) | pass | section 9, `rulegen/*.md` |
| Dataset and paper cited as the license requires | pass | Citation section |
| `examples/README.md` lists the run | pass | Runs row |

## Reproduction

Every step runs on a Linux host with Docker (DGX: arm64; lg-montimage: x86_64).

1. **Engines and wrappers:** `evidence/arm64-repro/dgx-setup.md` (MMT image build, `bin/env.sh`, `snort.sh image`,
   `suricata.sh` pinned image, `snort2.Dockerfile`).
2. **Lab tests per writer:** the commands in `rulegen/<engine>-<group>.md`. Labs and generators are in
   `lab/<engine>/<group>/`. The Snort G1 generator image needs the third-party tool sources fetched first (`SOURCES.md`).
3. **Cross-fire, FP subset and 6-pcap replay:** `evidence/scripts/README.md`. These are the pilot scripts with the diffs
   listed in `evidence/versions.md`, run with `ATT_BUNDLE` set to this bundle. Replays use
   `evidence/replay/{snort,suricata}.rules` and `mmt-rules/`.
4. **Scoring once the captures exist:** place them under `$ATT_DATA/pcaps/`, then run the pilot's `prep.sh`,
   `run_all.sh` (rulesets `snort suricata mmt`, plus `et2-default et2-max` for the baseline) and `score_all.sh`
   with `ATT_BUNDLE` set to this bundle. Fill section 4's detection and recall columns from `detection.csv` and
   `scores.csv`, and section 6's FTTAR and GM with `fp_score.py --detection`.

## What is committed and what is not (CC BY-NC-ND 4.0)

**Committed:**
- the rules, writer notes, lab definitions and lab pcaps (writers' own traffic only);
- `evidence/selection.tsv` (dataset metadata text, no addresses);
- aggregate CSVs: per-sid counts, summaries, cross-fire matrices;
- rule hashes and script diffs.

The batch is not in the site catalog yet: `landing-page/scripts/build-catalog.mjs` lists it in `NOT_IN_CATALOG` until it is scored.

**Not committed, kept on the DGX:**
- dataset pcaps and flow CSVs;
- CSE-CIC-IDS2018 pcaps, alert tables and engine logs;
- anything carrying a dataset or CIC address;
- third-party tool sources;
- lab pcaps over 1 MB (their hashes are in the writers' notes).

## Citation

- Dataset: F. J. Muñoz Calle, R. M. Estepa Alonso, A. Estepa Alonso, J. E. Díaz Verdejo, *Dataset of MITRE ATT&CK
  Enterprise network attack PCAPNG*, idUS, Universidad de Sevilla, 2026. https://doi.org/10.12795/11441/188391, CC BY-NC-ND 4.0.
  Used for non-commercial research. No part of the dataset is redistributed.
- Paper: J. Muñoz-Calle, R. Estepa, A. Estepa, J. E. Díaz-Verdejo, "Detection capability and operational usability of
  network IDS Snort: A study based on MITRE ATT&CK framework", *Computers & Security* 172 (2027) 105189.
  https://www.sciencedirect.com/science/article/pii/S0167404826003652
- Benign traffic: CSE-CIC-IDS2018, Canadian Institute for Cybersecurity and Communications Security Establishment,
  https://www.unb.ca/cic/datasets/ids-2018.html
