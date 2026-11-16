# Attack Brief

## Rule Type
`EVASION` — Detect TCP SYN packets that carry payload data, a classic IDS evasion / OS fingerprinting technique.

## Scope
- **Protocol:** TCP
- **Port:** Any (connection-initiation phase, port-agnostic)
- **Variant:** Any TCP SYN packet (SYN=1, ACK=0, RST=0, FIN=0) that carries payload data bytes in its payload section.
- **Threshold:** None — a single occurrence triggers the alert.

## Rationale
In the TCP protocol, a SYN packet is a connection initiation message and carries no application data. Any payload inside a SYN packet is anomalous and indicates either:
1. **OS fingerprinting** (e.g., Nmap's `--scanflags` or `--data-length` options send crafted SYN packets with data to fingerprint the target stack)
2. **IDS evasion** — some IDS/IPS systems only inspect payload in packets after the 3-way handshake, missing data smuggled in the SYN itself.

## Authorizations (eval sandbox)
- PR: **NO** — sandbox constraints
- DPI issue filing: **NO** — sandbox constraints
- Local commits on a branch: **OK**
