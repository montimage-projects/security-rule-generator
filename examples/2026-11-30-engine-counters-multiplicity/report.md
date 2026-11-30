# Engine counters & alert multiplicity — experiment

**Result: COMPLETE.** Measured on the fork build (`rv313-mmtsec:24.04`, fork `main` `1efc149`): `counter_min`/`counter_max` change nothing (901 vs 902 byte-identical up to the property id) and a k-event `THEN` chain fires exactly N − k + 1 alerts over N consecutive matching packets. `README.md` has the build/run commands and the measured table; `mk_pcaps.py` rebuilds the pcaps.

## How the attacks work and how the rules detect them

### Rule 901 — two-probe baseline (no counters)

**Attack.** A TCP SYN half-open port scan: the scanner sends SYN probes to different ports of one host to learn which services listen, never completing the handshake.

**Signal.** Two SYN packets (`tcp.flags == 2`) from one source to one destination on different destination ports inside 10 s; distinctive because ordinary clients do not open connections to a run of different ports that fast.

**Rule logic.** 2-event `THEN` chain: event 1 matches any SYN, event 2 a SYN from the same `ip.src`/`ip.dst` (back-references) with `tcp.dest_port` different from event 1's. Window `delay_max="10"` s, `delay_min="0+"` strictly after. No counter attributes.

**Look-alikes.** A client that opens two connections to two ports of one host within 10 s — rare for the scanned 2000-2009 range; a real deployment would narrow the window or the port span.

**Evasions.** Scanning slower than one step per 10 s, or re-probing only ports already seen, completes no chain. Fragmented or non-SYN scans (FIN, ACK) never match event 1.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — Network Service Discovery / scanning technique
- Detection: none found — searched: the experiment's own measurements (README.md)

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: a SYN scan exploits no vulnerability

### Rule 902 — two-probe chain with counters declared

**Attack.** Same SYN scan as rule 901: probes to different ports of one host to enumerate listening services.

**Signal.** Identical to 901 — two SYN packets, same source and destination, different ports, within 10 s.

**Rule logic.** Byte-for-byte the 901 chain plus `counter_min="100" counter_max="200"` on the property: the experiment proving those attributes are parsed but never applied.

**Look-alikes.** Same as rule 901.

**Evasions.** Same as rule 901; the counter bounds would nominally also be evaded by scans below 100 or above 200 packets — the measurement shows they are not applied at all.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — Network Service Discovery / scanning technique
- Detection: none found — searched: the experiment's own measurements (README.md)

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: a SYN scan exploits no vulnerability

### Rule 903 — three-probe chain

**Attack.** Same SYN scan as rule 901, this time requiring three different probed ports.

**Signal.** Three SYN packets, same source and destination, three different destination ports, within 10 s.

**Rule logic.** 3-event left-leaning `THEN` chain (`op[e1,e2]` THEN `e3`): each event a SYN tied to event 1's `ip.src`/`ip.dst`, each new event's `tcp.dest_port` different from every earlier event's. Window 10 s per step, `0+` spacing.

**Look-alikes.** Same as rule 901, rarer still: three different ports of one host in 10 s.

**Evasions.** Same as rule 901 — slow scans and non-SYN probes complete no chain.

**Sources.**
- Attack: https://attack.mitre.org/techniques/T1046/ — Network Service Discovery / scanning technique
- Detection: none found — searched: the experiment's own measurements (README.md)

**References.**
- ATT&CK: T1046 https://attack.mitre.org/techniques/T1046/ — Network Service Discovery
- CVE: none found — searched: a SYN scan exploits no vulnerability
