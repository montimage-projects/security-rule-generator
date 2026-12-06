# DNS reflection/amplification lab

198.51.100.3 (dnsdrdos) sends DNS queries with a spoofed source address = 198.51.100.4 (victim) to the resolver 198.51.100.2 (dnsmasq). The resolver answers to the spoofed victim, reflecting a response flood. Capture in the reflector netns (udp 53).

## References
- ATT&CK T1498.002 (attack.mitre.org), fetched this run.
- dnsdrdos (Seabreg/dnsdrdos).
