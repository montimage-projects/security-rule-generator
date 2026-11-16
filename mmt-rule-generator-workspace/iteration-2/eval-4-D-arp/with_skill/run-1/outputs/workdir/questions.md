# Questions (unattended — recommendations)

1. **Which variant?** — Duplicate MAC reply for same IP. RECOMMENDATION: Detect when 2+ different MAC addresses reply to the same ARP request (ar_tip) within a time window.
2. **Target protocol/port?** — ARP (layer 2, no port). RECOMMENDATION: Use arp.ar_op, arp.ar_tip, arp.ar_tha.
3. **Rule intent?** — ATTACK. RECOMMENDATION: ATTACK type.
4. **Thresholds?** — RECOMMENDATION: 2 different MACs within 10 seconds for the same ar_tip.
5. **Authorizations?** — RECOMMENDATION: PR=yes, DPI issue=yes.
