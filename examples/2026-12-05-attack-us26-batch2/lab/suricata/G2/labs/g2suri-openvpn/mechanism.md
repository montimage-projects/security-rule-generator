# Mechanism: OpenVPN 2.6 TLS client/server handshake (UDP, UDP+tls-crypt, TCP) vs other UDP/TCP traffic on the same port

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap, openvpn 2.6.19 --tls-client handshake + 12 s of tunnel keepalive against --tls-server (dev null)
  V-->>G: server replies
```

Attack traces: attack-udp.pcap, attack-udp-tlscrypt.pcap, attack-tcp.pcap: openvpn 2.6.19 --tls-client handshake + 12 s of tunnel keepalive against --tls-server (dev null).
Benign traces: benign.pcap: random UDP datagrams and a TLS session (openssl s_client) to port 1194.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## attack-udp.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-udp traffic
```

Real lab capture of mode attack-udp; the rule must fire.

## attack-udp-tlscrypt.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-udp-tlscrypt traffic
```

Real lab capture of mode attack-udp-tlscrypt; the rule must fire.

## attack-tcp.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack-tcp traffic
```

Real lab capture of mode attack-tcp; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1133 External Remote Services (attack.mitre.org/techniques/T1133/)
