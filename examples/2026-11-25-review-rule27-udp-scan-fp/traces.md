# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt` and `candidates.txt`; `session-shape.txt` gives the measured shape of every one.
Rungs of the evidence ladder: 1 = supplied with the request (none), 2 = stock check captures of the test bed, 3 = lab and field captures, 4 = edited or crafted.

## Field capture (rung 3)

| Label | Kind for rule 27 | Content |
|---|---|---|
| `own-host-udp-15min` | benign | 15 minutes of all UDP on the affected workstation's monitored interface, headers and the first 214 bytes of payload (256-byte snap length), taken during the review with tcpdump in a container (no change to the host, the probe or Tailscale). 70,270 frames, 4,777 of them IPv4 UDP (most of the rest is IPv6 DHCP and multicast). It holds the workstation's Tailscale traffic: 520 disco messages and 445 WireGuard messages. In 15 minutes the system Tailscale daemon pinged 16 distinct ports of one peer site's public address, but never more than 3 of them within 10 ms. The original rule stays silent on it (0 alerts). It stays on the review host. |

The capture shows the traffic the field alerts name — the Tailscale daemon's disco pings from its one UDP port to many ports of one peer address — but not at the alerting density: the field alerts came in bursts between 06:00 and 14:00 UTC, and the capture was taken at 17:00 UTC. The edited traces below rebuild one path-discovery round from its packets.

## EDITED from the field capture (rung 4)

Written with a small stdlib pcap writer from the field capture's own disco pings: the payload bytes (the disco magic, the sender's disco key, the nonce and the sealed ping) and the addresses are real; the timing, and for one trace the ports, are new. UDP and IP checksums are recomputed; frames are padded to 60 bytes as on the wire.

| Label | Kind | Content |
|---|---|---|
| `tailscale-disco-burst-6` | benign | The first disco ping the workstation sent to each of 6 ports of one peer site's public address — the 6 ports the field alerts of that pair name — sent 0.3 ms apart from source port 41641: one path-discovery round. 6 frames. |
| `tailscale-disco-burst-16` | benign | The same for all 16 ports the workstation pinged on that address during the capture. 16 frames over 4.5 ms. |
| `tailscale-userspace-burst` | benign | The pings of `tailscale-disco-burst-6` sent from a random source port (the workstation's second, userspace Tailscale daemon) to 6 ports of another peer's address, the ports its field alerts name. 6 frames. |

## Lab captures (rung 3)

Made with cyberlab 1.4.0 on an isolated Docker network: a generator container (Debian 13, nmap 7.95, traceroute 2.1.6) and a victim container (Python 3.12 on Alpine) that answers any datagram on UDP 53, 123 and 161; every other UDP port is closed, so the victim's kernel answers with ICMP port unreachable, rate-limited as on any Linux host. Captured on the victim side (UDP, ICMP and TCP). Every trace passed its cyberlab expectations (counts, distinct ports, 10 ms windows, source ports, payload prefix, both directions).

| Label | Kind for rule 27 | Content |
|---|---|---|
| `nmap-udp-scan` | attack | `nmap -sU -T4 --max-retries 0 --top-ports 100`: 100 probes from one source port in 0.5 s (nmap's protocol payloads to the ports it knows, empty datagrams elsewhere), replies from 53/123/161 and ICMP port unreachable for some closed ports. 172 frames. |
| `nmap-udp-scan-t3` | attack | `nmap -sU --top-ports 100`, default timing and retries: 52 s, several source ports (nmap changes the source port on each retry), slowing down as the victim rate-limits its unreachables. 657 frames. |
| `nmap-udp-scan-sport41641` | attack | As `nmap-udp-scan`, every probe from source port 41641 (`-g 41641`, Tailscale's default port). 172 frames. |
| `nmap-udp-scan-highports` | attack | `nmap -sU -T4 --max-retries 0 -p 40000-40099`: 100 empty probes to ports at or above 40000. 130 frames. |
| `nmap-udp-scan-disco-prefix` | evasion | As `nmap-udp-scan` with `--data 5453f09f92ac` followed by 32 zero bytes: every probe's payload starts with the Tailscale disco magic. 172 frames. |
| `udp-traceroute` | benign | Linux `traceroute -n` to the victim (UDP, default options): 16 probes at once, each from its own source port, to ports 33434-33449, each answered by an ICMP port unreachable (the victim is one hop away). 45 frames. |
| `nmap-tcp-syn-scan` | must stay silent | `nmap -sS -T4 --max-retries 0 --top-ports 100`: TCP only. 224 frames. |

To regenerate an equivalent: a cyberlab mission with one Linux victim running a UDP responder on 53, 123 and 161 and one generator image holding nmap and traceroute; run the modes above; capture in the victim's network namespace.

## CRAFTED (rung 4)

Synthetic frames written with the same stdlib pcap writer; scanner 10.0.0.2, target 10.0.0.1 (lab addresses).

| Label | Kind | Content |
|---|---|---|
| `broadcast-discovery` | benign | One LAN host sends one 32-byte discovery datagram from one source port to 255.255.255.255 on 4 ports (10004, 22222, 27015, 52007 — ports its field alerts name), 0.2 ms apart. 4 frames. |
| `udp-scan-broadcast` | evasion | A scanner sends 100 empty datagrams to 255.255.255.255 on ports 1000-1099, 0.1 ms apart. 100 frames. |
| `udp-scan-unpadded` | attack | A scanner sends 6 empty datagrams to 6 ports of one target, 0.5 ms apart, in 42-byte frames with no Ethernet padding (as captured on the sending host). It checks that the fixed rule still evaluates empty probes: there `udp.p_payload` is absent. 6 frames. |

## Stock checks (rung 2)

| Label | Kind | Content |
|---|---|---|
| `stock-27-udp-scan` | attack | Check 27.udp_scan: one source sends 10 empty datagrams to 5 ports of one target within 0.5 ms. 10 frames. |
| `stock-27-nmap-udp-scan` | attack | Check 27.nmap_udp_scan: `nmap -sU`, probes from one source port to ports 1-100, ICMP port unreachable answers. 115 frames. |
| `stock-27-dns-burst` | benign | Check 27.dns_burst_benign: one client sends 12 DNS queries from 12 source ports to port 53 of one server in 0.3 ms, with the answers. 24 frames. |
| `stock-26-protocol-scan`, `stock-42-null`, `stock-44-ack`, `stock-53-frag-udp` | must stay silent | The captures of checks 26 (IP protocol scan), 42 (TCP NULL scan), 44 (`nmap -sA`) and 53 (overlapping UDP fragments). |

The whole stock set (97 checks) is also replayed by the regression diff; rule 27 alerts on 2 of them, both UDP scans (`regression-diff.txt`).
