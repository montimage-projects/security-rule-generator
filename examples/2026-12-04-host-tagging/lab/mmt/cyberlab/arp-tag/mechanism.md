# Mechanism: an ARP-poisoning MitM, a bystander, and the attacker host after a quiet gap

**Who is who:** the `victim` is a UDP receiver at `192.0.2.10`; the `peer` is a benign streaming host at `192.0.2.20`; the `bystander` is a second benign streaming host at `192.0.2.40`; the `generator` is the attacker at `192.0.2.30`. Each container sets a fixed locally administered MAC at runtime: victim `02:00:00:00:00:10`, peer `02:00:00:00:00:20`, attacker `02:00:00:00:00:30`, bystander `02:00:00:00:00:40`.

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant B as Bystander benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: learning window, at least 8 s
  P->>V: direct UDP stream and acknowledgements
  B->>V: direct UDP stream and acknowledgements, whole run
  A->>V: harmless ICMP probe before the modes diverge
  Note over A: attack only
  loop every poison interval
    A->>V: forged ARP reply mapping peer IP to attacker MAC
    A->>P: forged ARP reply mapping victim IP to attacker MAC
  end
  loop poisoned exchange
    P->>A: UDP frame whose IP destination is victim
    A->>V: userspace relay of the same IP packet
    V->>A: acknowledgement whose IP destination is peer
  end
  Note over A: both modes, after a quiet gap
  A->>V: truthful ARP announcement of its own binding and the ICMP probe
```

The lab is a copy of the `arp-binding-baseline` lab (security-rule-generator #95) with two additions. A bystander streams UDP to the victim for the whole run with its own fixed MAC; the attacker never poisons its binding, so its frames never touch the attacker MAC. After the relay ends the attacker waits `TAIL_SECONDS` (10 s), then announces its own binding and repeats the harmless ICMP probe, in both modes. The peer stops streaming after `STREAM_SECONDS` (20 s), so the poisoned stream ends before the tail and the attacker MAC is quiet for at least 5 s before it.

In attack mode the attacker sends targeted ARP replies every 0.7 s that bind the peer IP to the attacker MAC at the victim, and the victim IP to the attacker MAC at the peer, and relays the poisoned stream in userspace; forward-chain drops keep kernel forwarding out of the trace. The capture shares the victim's network namespace and keeps ARP, ICMP and the UDP stream from the four documented MACs only, which keeps Docker's startup frames out of the learning window.

## attack.pcap

Roles: victim = 192.0.2.10, peer = 192.0.2.20, attacker = 192.0.2.30, bystander = 192.0.2.40

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant B as Bystander benign streamer
  participant A as Attacker generator
  participant V as Victim receiver
  Note over P,V: first 8 s, direct baseline only
  P->>V: UDP frame
  B->>V: UDP frame
  A->>V: harmless ICMP probe
  loop every poison interval after the window
    A->>V: forged reply peer IP is at attacker MAC
  end
  loop relayed stream
    A->>V: relayed peer frame with attacker Ethernet source
    V->>A: acknowledgement for peer IP
  end
  B->>V: direct UDP frames continue
  Note over A: quiet gap of at least 5 s
  A->>V: ARP announcement of its own binding, ICMP probe
```

The first 8 seconds hold the direct exchanges and no forged binding; after them the forged replies repeat and the relayed frames appear while the bystander keeps its direct exchange. After the poisoned stream ends and a quiet gap, the attacker's own announcement and probe close the trace: frames from the attacker MAC that are not themselves an attack.

## benign.pcap

Roles: victim = 192.0.2.10, peer = 192.0.2.20, attacker = 192.0.2.30, bystander = 192.0.2.40

```mermaid
sequenceDiagram
  participant P as Peer benign streamer
  participant B as Bystander benign streamer
  participant A as Idle generator
  participant V as Victim receiver
  A->>V: same harmless ICMP probe
  loop stream interval for the whole run
    P->>V: UDP frame
    B->>V: UDP frame
  end
  Note over A: no poisoning and no relay
  A->>V: same announcement and probe after the gap
```

The benign twin uses the same hosts, timing and streams, and the same tail. No IP ever appears behind the attacker MAC, so no host gets tagged.

## References

- [MITRE ATT&CK T1557.002: Adversary-in-the-Middle: ARP Cache Poisoning](https://attack.mitre.org/techniques/T1557/002/) — the technique this lab reproduces, checked at its source.
- [CAPEC-94: Adversary in the Middle (AiTM)](https://capec.mitre.org/data/definitions/94.html) — the attack pattern this lab follows, checked at its source.
- [RFC 826: An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826) — ARP request and reply fields.
