# Questions & Recommendations

## Q1: Rule intent
**Question:** What is the rule intent — `ATTACK` (match the attack), `SECURITY` (alert when normal behaviour is violated), or `EVASION`?
**Recommendation:** `EVASION` — SYN-with-data is a well-known evasion / OS fingerprinting technique, not an exploit in itself.

## Q2: Target protocol and port
**Question:** Which target protocol/service and port should be detected?
**Recommendation:** TCP, any port — SYN packets with data are protocol-agnostic; they arrive on whatever port the connection targets.

## Q3: Variant / stage
**Question:** Which variant or stage to detect?
**Recommendation:** Detect any TCP SYN packet (no ACK flag set, no RST/FIN) that carries payload data bytes — this covers both the OS fingerprinting variant and the general IDS evasion variant.

## Q4: Thresholds
**Question:** Rate, count, or time-window thresholds?
**Recommendation:** No threshold — a single SYN-with-data packet is anomalous and should trigger immediately.

## Q5: Authorizations
**Question:** Open a PR when all checks pass? File an mmt-dpi issue if a DPI gap is found?
**Recommendation:** PR = NO (per eval sandbox constraints). DPI issue = NO (no filing issues in this sandbox).
