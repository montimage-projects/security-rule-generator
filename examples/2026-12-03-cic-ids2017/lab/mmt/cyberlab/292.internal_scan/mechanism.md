# Mechanism: internal host and port scan from a compromised LAN host (nmap)

**Who is who:** the scanner (the compromised host) is the `generator` service, running real nmap 7.95; the internal clients are the `victim` service, one container that holds its own address and 16 aliases of the same /24 and answers on a few service ports for all of them. The capture runs in the scanner's network namespace so it sees the traffic to every address. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Scanner (generator, nmap)
  participant V as Internal clients (victim, 17 addresses)
  loop every address of the /24
    A->>V: ARP who-has x.x.x.N
    V-->>A: ARP reply (17 live addresses)
  end
  loop each live address, top 100 ports
    A->>V: SYN
    V-->>A: SYN-ACK (open) or RST-ACK (closed)
  end
```

On its own LAN nmap first asks ARP for every address of the target range, then probes each live address on many ports. A detector keys on breadth in a short time: many ARP targets from one sender, many destination ports of one host from one source, and resets from many hosts to one host. A normal client ARPs for a few peers, uses a few service ports, and is refused by one or two hosts.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Scanner (generator)
  participant V as Internal clients (victim)
  A->>V: nmap -sn /24: 538 ARP requests for 256 addresses in ~2 s
  A->>V: nmap -sS --top-ports 100 of 17 addresses: 100 SYNs each
  V-->>A: RST-ACK from all 17 (closed ports), SYN-ACK on 22/80/135/139/445/3389
  A->>V: nmap -sT -p 1-150 of 4 addresses (full connects)
```

Rules 292 (once per scanned host), 293 and 294 fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant V as Internal servers (victim)
  loop 3 rounds, 3 servers, 3 page loads
    C->>V: HTTP GET /index.html on 80
  end
  C->>V: 3 connects to closed port 8080 (RST-ACK)
  C->>V: 2 pings to 2 servers
```

Rules 292-294 stay silent.

## References
- [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/)
- [T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/)
- [CAPEC-300 Port Scanning](https://capec.mitre.org/data/definitions/300.html), [CAPEC-287 TCP SYN Scan](https://capec.mitre.org/data/definitions/287.html), [CAPEC-292 Host Discovery](https://capec.mitre.org/data/definitions/292.html)
- [nmap host discovery](https://nmap.org/book/man-host-discovery.html), [nmap port scanning techniques](https://nmap.org/book/man-port-scanning-techniques.html)
