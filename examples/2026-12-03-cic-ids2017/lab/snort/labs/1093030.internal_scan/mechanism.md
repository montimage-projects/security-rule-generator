# Mechanism: Internal port scan from a compromised host

**Who is who:** the attacker is the lab `generator` service, playing the compromised LAN host that runs nmap and the Metasploit portscan module; the victim is the `victim` service, another LAN host with web servers on 80 and 8080 and every other port closed. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Compromised host (nmap / Metasploit)
  participant V as LAN host
  loop every port 1-1024
    A->>V: SYN
    V-->>A: RST/ACK seq 0 (closed) or SYN/ACK (open)
  end
  A->>V: OS-detection probes (T1-T7, ECN)
  A->>V: HTTP requests with the NSE User-Agent
```

After the compromise the attacker maps the internal network from the victim host. nmap's SYN scan sends raw SYNs with window 1024 and only an MSS option; closed ports answer RST/ACK with sequence 0 (RFC 9293 3.10.7.1). OS detection adds probes with flag sets and windows no TCP stack sends (T3: SYN+FIN+URG+PSH, window 256; ECN: SYN+ECE+CWR, window 3). Version detection with default scripts sends HTTP requests with the NSE User-Agent. Metasploit's TCP portscan uses full kernel connects, so only the SYN rate gives it away. A detector counts SYNs and resets per host and matches the fixed probe shapes.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as nmap
  participant V as LAN host
  A->>V: -sS 1-1024 (window 1024)
  A->>V: -O probes (T3 SFPU w256, ECN SEC w3, ...)
  A->>V: -sV -sC 80,8080 (NSE User-Agent)
```

## attack-connect.pcap

```mermaid
sequenceDiagram
  participant A as Metasploit portscan/tcp
  participant V as LAN host
  loop 1-1024, 10 threads
    A->>V: connect() (kernel SYN)
    V-->>A: RST/ACK or SYN/ACK then FIN
  end
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as User
  participant V as LAN host
  C->>V: 5 page loads, 6 parallel connections each
  C->>V: 3 connects to closed 8443
  C->>V: 40 API calls on 8080 in 10 s
```

## References
- [nmap port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html) - SYN and connect scans
- [nmap OS detection methods](https://nmap.org/book/osdetect-methods.html) - T1-T7 and ECN probes
- [nmap osscan2.cc](https://github.com/nmap/nmap/blob/master/osscan2.cc) - probe flags and windows
- [nmap nselib/http.lua](https://github.com/nmap/nmap/blob/master/nselib/http.lua) - NSE User-Agent
- [RFC 9293 3.10.7.1](https://www.rfc-editor.org/rfc/rfc9293#section-3.10.7.1) - closed port answers RST with seq 0
- [MITRE ATT&CK T1046](https://attack.mitre.org/techniques/T1046/) - Network Service Discovery
- [MITRE ATT&CK T1018](https://attack.mitre.org/techniques/T1018/) - Remote System Discovery
- [CAPEC-300](https://capec.mitre.org/data/definitions/300.html) - Port Scanning
