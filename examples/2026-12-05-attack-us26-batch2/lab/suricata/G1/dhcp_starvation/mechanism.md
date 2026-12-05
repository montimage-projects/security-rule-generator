# DHCP starvation lab

198.51.100.3 (DHCPig) floods DHCP DISCOVERs with random chaddr to the dnsmasq DHCP server 198.51.100.2, exhausting the lease pool. Capture in victim netns (udp 67/68). Benign: one normal DISCOVER/OFFER/REQUEST exchange.

## References
- ATT&CK T1499.002 (attack.mitre.org), fetched this run.
- DHCPig kamorin/DHCPig (pig.py), yersinia dhcp.c.
