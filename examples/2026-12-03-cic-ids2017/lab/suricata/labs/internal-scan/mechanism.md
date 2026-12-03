# Mechanism: nmap internal network scan (Infiltration)

**Who is who:** the attacker is the `generator` service, the real nmap 7.95 (a stand-in for the compromised host scanning internal clients); the victim is the `victim` service, a lab web server (nginx). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (nmap)
  participant V as Victim (nginx)
  loop ports 1-1024
    A->>V: TCP SYN (raw -sS, or full connect -sT)
    V-->>A: SYN/ACK (open) or RST/ACK (closed)
  end
  A->>V: -O OS-fingerprint probes (crafted flag combinations)
```

How it works: nmap sends a probe to each port and reads the reply to map services; -O sends crafted packets and reads how the stack answers. What a detector keys on: nmap's raw SYN probe (window 1024, a 24-byte TCP header whose only option is MSS 1460 `02 04 05 b4`) at a high rate from one source (rule 1094040); the burst of RST/ACK with sequence 0 that closed ports return (rule 1094041); and the T3 OS-detection probe with SYN+FIN+PSH+URG set, which no TCP stack sends in normal traffic (rule 1094042).

## attack.pcap
```mermaid
sequenceDiagram
  participant A as nmap -sS
  participant V as nginx
  loop 1024 ports
    A->>V: raw SYN (win 1024, MSS only)
    V-->>A: RST/ACK (closed) or SYN/ACK (80 open)
  end
```
nmap -sS -p 1-1024; rules 1094040 and 1094041 fire.

## attack-connect.pcap
```mermaid
sequenceDiagram
  participant A as nmap -sT
  participant V as nginx
  loop 1024 ports
    A->>V: full connect (kernel SYN)
    V-->>A: RST/ACK (closed)
  end
```
nmap -sT -p 1-1024 (the host's own stack); rule 1094041 fires.

## attack-os.pcap
```mermaid
sequenceDiagram
  participant A as nmap -O
  participant V as nginx
  A->>V: T3 probe SYN+FIN+PSH+URG, and other crafted probes
  V-->>A: replies nmap reads for fingerprinting
```
nmap -O OS-detection probes; rule 1094042 fires on the T3 probe.

## benign.pcap
```mermaid
sequenceDiagram
  participant U as Client
  participant V as nginx
  loop 5
    U->>V: GET / HTTP/1.1
    V-->>U: 200 OK
  end
```
5 ordinary HTTP GETs to one port; rules 1094040-1094042 stay silent.

## References
- [MITRE ATT&CK T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — the scan stage of Infiltration
- [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-301 TCP Connect Scan](https://capec.mitre.org/data/definitions/301.html), [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-312 Active OS Fingerprinting](https://capec.mitre.org/data/definitions/312.html)
- [nmap source](https://github.com/nmap/nmap) — nmap.h (TCP_SYN_PROBE_OPTIONS = MSS 1460), tcpip.cc (th_win = htons(1024)); [nmap OS detection](https://nmap.org/book/osdetect-methods.html) (T-series probes)
- [RFC 9293 section 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293.txt) — a SYN to a closed port is answered with <SEQ=0>...<CTL=RST,ACK>
