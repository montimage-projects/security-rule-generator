# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt` and `candidates.txt`; `session-shape.txt` gives the measured shape of every one.
Rungs of the evidence ladder: 1 = supplied with the request (none), 2 = stock check captures of the test bed, 3 = lab and field captures, 4 = edited or crafted.

Asked for but not available: the TII-SSRC-23 dataset's own captures (`http_dos`, `mirai_ddos_http`, the rule's original evidence) are not on the review host. The floods below are new lab captures.

## Field captures (rung 3)

Two captures of the affected workstation's own TCP port 80 traffic on its monitored interface, taken during the review with tcpdump in a container (no change to the host, the probe or Tailscale). During each, ordinary apt runs were started in throwaway Ubuntu containers on the workstation, against the public Ubuntu ports mirrors it uses (no flood: one `apt-get update` and one package download each). They stay on the review host.

| Label | Kind for rule 309 | Content |
|---|---|---|
| `own-host-http-15min` | benign | 15 minutes, 39,525 frames, 91 connections. Two `apt-get update` runs (Ubuntu 24.04 and 22.04, apt 2.8.4 and 2.4.14) and a download of 70 packages (85 MB in 2 s); the Tailscale daemon's captive-portal check (Go HTTP client, `GET /generate_204?t=<time>` to 5 relay servers, one connection per request, 15 requests per second for 5 s); the desktop's connectivity check. At most 15 request packets in one second over all hosts, 12 to one server. |
| `own-host-http-apt-10min` | benign | 10 minutes, 27,756 frames, 53 connections. A download of 159 packages (161 MB in 6 s) over 3 connections to 3 mirror addresses, the captive-portal check again, and another container's apt run (apt 3.0.3, to a Debian mirror's CDN). At most 12 request packets in one second over all hosts and to one server, although apt sent up to 48 requests per second: it pipelines several requests in one segment. |

Neither capture reached the original rule's threshold, so neither reproduces the field alert by itself. They show what the rule counts on that workstation: apt and the VPN daemon, in short bursts to several servers at once.

## EDITED from the field captures (rung 4)

Written with a small stdlib pcap editor from the captures' own packets, selected by the client ports of their flows. Only the timing changes, and in one trace the client ports (with recomputed TCP checksums).

| Label | Kind | Content |
|---|---|---|
| `tailscale-captive-check` | benign | The captive-portal check's 73 connections of `own-host-http-15min`, unchanged. 805 frames; 15 request packets per second over 5 s, 3 per relay server. |
| `tailscale-captive-check-x2` | benign | The same plus a copy 0.25 s later on new client ports: the workstation's second Tailscale daemon checking in the same seconds. 1,610 frames; 32 request packets in the busiest second, 7 per relay server. |
| `apt-and-captive-check` | benign | The check plus the apt flows of `own-host-http-15min`, moved so that apt's busiest second (11 request packets) falls in the check's busiest second (15). 39,262 frames; 27 request packets in one second over 7 servers, at most 12 to one. |
| `apt-two-runs` | benign | The apt flows of both captures, the second capture's moved onto the first one's busiest second: two apt runs at once against different mirror addresses. 64,446 frames; 24 request packets in one second, at most 14 to one server. |

## Lab captures (rung 3)

Made with cyberlab 1.4.0 on an isolated Docker network with TEST-NET-2 addresses: a generator container (Python 3.12 stdlib HTTP/1.1 client, keep-alive, one request per segment unless stated) and a victim nginx 1.27.5 serving a page, 40 small assets and "ok" on any other path. Captured on the victim side. Every trace passed its cyberlab expectations (counts, per-second windows, sources, connections, both directions). `gen.py` gained the pipelined mode after the first four traces were made, without changing their branches; their documents report "lab inputs changed: gen.py".

| Label | Kind for rule 309 | Content |
|---|---|---|
| `http-flood` | attack | 20 keep-alive connections from one source, `GET /?q=<random>` as fast as nginx answers, for 3 s (a GoldenEye-style flood): 29,743 requests, up to 10,019 in one second. 119,309 frames. |
| `http-flood-60rps` | attack | 4 keep-alive connections from one source, 60 requests per second in all for 10 s: 600 requests. 2,612 frames. |
| `http-flood-distributed` | attack | 10 source addresses, each 4 requests per second on its own keep-alive connection for 10 s: 40 requests per second to the server, none above 4 from one source. 2,070 frames. |
| `http-flood-pipelined` | evasion | 4 connections from one source, each sending 10 pipelined GETs in one segment 4 times a second for 10 s: 1,600 requests, 160 per second, in 16 request packets per second. 6,296 frames. |
| `page-load` | benign | One client loads a page and its 40 assets over 6 keep-alive connections, as a browser does, in under one second, then stays idle 5 s: 41 requests to one server in one second. 212 frames. |

To regenerate an equivalent: a cyberlab mission with one nginx victim and one Python generator holding several TEST-NET addresses; run the modes above; capture in the victim's network namespace.

## Stock checks (rung 2)

| Label | Kind | Content |
|---|---|---|
| `stock-15-nikto` | attack | Check 15.nikto: the Nikto 2.1.5 web scanner against one server, 390 connections, 36 request packets in its busiest second. Classed attack: a request rate the flood rule exists to report. 2,642 frames. |
| `stock-44.45.56-http-parallel` | benign | Check 44.45.56.http_parallel_benign: one client fetching from one server over 16 parallel connections, 80 request packets in one second. 288 frames. |
| `stock-56.57-syn-flood`, `stock-220-dicom-association-flood`, `stock-20-icmp-redirect-flood` | must stay silent | The captures of checks 56.57 (TCP SYN flood), 220 (DICOM association flood) and 20 (ICMP redirect flood): floods of other protocols. |

The whole stock set (97 checks) is also replayed by the regression diff; rule 309 alerts on 2 of them (`regression-diff.txt`).
