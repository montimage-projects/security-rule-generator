# Raw-packet DoS flood lab

Who is who: 198.51.100.3 (generator, hping3) floods 198.51.100.2 (nginx victim). A UDP sink in the victim netns absorbs UDP/80 and UDP/19. Capture runs in the victim netns (tcp or udp or icmp).

Each mode emits one flood type (see mission Tool modes). LAND spoofs src=dst=victim. Smurf sends ICMP echo-requests; the kernel answers echo-replies. Benign sends a few ordinary HTTP GETs and pings.

## References
- ATT&CK T1498.001/T1498.002/T1499.001/T1499.002 (attack.mitre.org), fetched this run.
- hping3 antirez/hping source (sendtcp.c, sendudp.c, sendicmp.c).
