# hping3 DoS flood lab — mechanism

## Who is who
- **victim** `203.0.113.2` — python:3.12-slim running a stdlib responder: TCP/80 (minimal HTTP), UDP/19 (RFC 864 chargen), UDP/53 (stub).
- **generator** `203.0.113.3` — Debian 11 with distro `hping3`; sends each flood then exits 0.
- **capture** — tcpdump in the victim's network namespace (`tcp or udp or icmp`).

## How the floods work
```mermaid
sequenceDiagram
  participant A as attacker 203.0.113.3
  participant V as victim 203.0.113.2
  A->>V: udp.pcap  UDP/53, empty payload, >=1500 (direct flood)
  A->>V: chargen.pcap  UDP/19 direct (Fraggle); V amplifies chargen replies back to A
  A->>V: icmp.pcap  ICMP echo spoofed src=victim (Smurf stand-in)
  A->>V: syn.pcap  TCP SYN, --rand-source, window 512, no options (spoofed SYN flood)
  A->>V: land.pcap  TCP SYN src=dst=victim, sport=dport=80 (LAND)
  A->>V: synack.pcap  unsolicited TCP SYN-ACK flood (reflection as seen at the victim)
  A->>V: rst.pcap  nping bare-RST flood (connection reset attack)
  A->>V: dhcp.pcap  DHCPig-faithful DISCOVER flood, fresh MAC/xid (starvation, emulator)
  A->>V: dns.pcap  dnsdrdos spoofed google.com A queries (reflection, emulator)
  A->>V: metasploit.pcap  synflood emulator: random TTL 128-255, window 1-4096
  A->>V: loic_udp.pcap  LOIC UDP "U dun goofed" (emulator)
```

Each trace is one hping3 invocation; see `hping3_driver.py`. hping3 defaults relied on: TCP window 512 (`DEFAULT_SRCWINSIZE`) and empty payload (`data_size = 0`), both from `hping2.h`.

## References
- ATT&CK T1498.001 https://attack.mitre.org/techniques/T1498/001/
- ATT&CK T1498.002 https://attack.mitre.org/techniques/T1498/002/
- ATT&CK T1499.001 https://attack.mitre.org/techniques/T1499/001/
- ATT&CK T1499.002 https://attack.mitre.org/techniques/T1499/002/
- hping3 source: https://github.com/antirez/hping (hping2.h defaults; sendtcp.c window; datafiller.c payload)
