# Mechanism: DHCPig 1.6 (pig.py) DHCP starvation against a dnsmasq DHCP server vs dhclient/udhcpc leases

**Who is who:** the attacker (or client) is the lab's `generator` service; the victim (or server) is the `victim` service. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack.pcap, pig.py -v 10 eth0 for 30 s against dnsmasq (pool .200-.230)
  V-->>G: server replies
```

Attack traces: attack.pcap: pig.py -v 10 eth0 for 30 s against dnsmasq (pool .200-.230).
Benign traces: benign.pcap: dhclient lease+release then busybox udhcpc lease.
What a detector keys on: see the rule header comments in rules-suricata/ (Signal line).

## attack.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: attack traffic
```

Real lab capture of mode attack; the rule must fire.

## benign.pcap

```mermaid
sequenceDiagram
  participant G as generator
  participant V as victim
  G->>V: benign traffic
```

Real lab capture of mode benign; must stay silent (look-alike traces are reported only).

## References
- [MITRE ATT&CK](https://attack.mitre.org/) — T1557.003 DHCP Spoofing (attack.mitre.org/techniques/T1557/003/)
