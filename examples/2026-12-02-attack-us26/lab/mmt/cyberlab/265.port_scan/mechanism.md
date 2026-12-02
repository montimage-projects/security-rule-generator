# Mechanism: TCP and UDP port scanning with nmap (T1046)

**Who is who:** the attacker is the lab's `generator` service, running nmap 7.95; the victim is the `victim` service, nginx 1.27 with TCP port 80 open and every other port closed. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, nmap)
  participant V as Victim (nginx)
  loop SYN scan, ports 1-1000
    A->>V: SYN to port N
    alt port closed
      V->>A: RST ACK
    else port 80 open
      V->>A: SYN ACK
      A->>V: RST
    end
  end
  loop connect scan, top 100 ports
    A->>V: kernel SYN with options, then RST or full handshake
  end
  loop UDP scan, top 25 ports
    A->>V: UDP probe to port N
    V-->>A: ICMP port unreachable (rate limited by the victim kernel)
  end
  A->>V: version scan, HTTP probes to port 80
```

A port scan sends one probe to each of many ports of one host and reads the answer: SYN-ACK means open, RST means closed, an ICMP port unreachable means a closed UDP port. What a detector keys on: one source touching many **different** destination ports of one host within a few seconds. Normal clients talk to one or a few service ports of a server. Rule 265 counts distinct TCP destination ports of probe segments (SYN-only, FIN-only, FIN+PSH+URG) per source and host in 5 s; rule 266 counts distinct UDP destination ports in 5 s. This lab runs the real nmap binary with the options the nmap reference guide documents; no change from the documented method except the port lists, which are kept short so the capture stays under 1 MB.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  A->>V: nmap -sS, 1000 SYN probes, about 1 s
  A->>V: nmap -sT, 100 connect probes
  A->>V: nmap -sU, 25 UDP probes, one retry
  A->>V: nmap -sV, HTTP probes to port 80
```

Expected verdicts: rule 265 fires (SYN and connect scans), rule 266 fires (UDP scan). Real capture.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (nginx)
  loop 5 page loads, 1 s apart
    C->>S: GET page, then 12 assets over 6 parallel connections to port 80
  end
  loop 40 queries, 100 ms apart
    C->>S: UDP query to port 53 from a new source port
    S-->>C: ICMP port unreachable
  end
```

Expected verdicts: rules 265 and 266 stay silent, because every TCP connection and every UDP datagram goes to one destination port. Real capture.

## References
- [Nmap reference guide: Port Scanning Techniques](https://nmap.org/book/man-port-scanning-techniques.html) — what -sS, -sT, -sU and -sV send
- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the technique
- [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html) — the attack pattern
