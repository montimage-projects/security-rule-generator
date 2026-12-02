# Mechanism

Who is who:
- generator: the scanner (nmap)
- victim: nginx web server, port 80 open, every other port closed

The scanner sends a TCP SYN to each port. An open port answers SYN/ACK, a closed port RST/ACK. With -sS nmap builds the SYN itself (raw socket): window 1024, a single MSS 1460 option. With -sT the kernel connects, so the SYN looks like any client SYN.

```mermaid
sequenceDiagram
  participant G as generator (nmap)
  participant V as victim (nginx)
  G->>V: SYN port p (x1000)
  V-->>G: RST/ACK (closed)
  V-->>G: SYN/ACK (port 80 open)
  G->>V: RST (-sS) or ACK then RST (-sT)
```

## attack.pcap

nmap -sS -Pn -n -T4 --top-ports 1000.

```mermaid
flowchart LR
  N[nmap -sS] -->|1000 raw SYN, win 1024, MSS only| V[victim]
  V -->|RST/ACK closed ports| N
```

## attack-connect.pcap

nmap -sT -Pn -n -T4 -p 1-1024.

```mermaid
flowchart LR
  N[nmap -sT] -->|kernel SYN x1024| V[victim]
  V -->|RST/ACK closed ports| N
```

## benign.pcap

20 curl GETs to port 80, then two refused connections to port 8080.

```mermaid
flowchart LR
  C[curl] -->|GET / x20| V[victim]
  C -->|2 SYN to 8080| V
  V -->|2 RST/ACK| C
```

## References
- T1046 Network Service Discovery: https://attack.mitre.org/techniques/T1046/
- CAPEC-300 Port Scanning: https://capec.mitre.org/data/definitions/300.html
- nmap tcpip.cc (default window 1024): https://raw.githubusercontent.com/nmap/nmap/master/tcpip.cc
- nmap nmap.h (TCP_SYN_PROBE_OPTIONS): https://raw.githubusercontent.com/nmap/nmap/master/nmap.h
