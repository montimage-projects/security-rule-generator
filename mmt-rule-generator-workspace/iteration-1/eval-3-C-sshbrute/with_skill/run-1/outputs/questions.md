# Questions for MMT Rule Generator — T1110.001 SSH Brute Force

## Q1: Threshold — how many SSH connection attempts in what time window?
**Question:** The user described "several connection attempts from the same source within a few seconds." What is the exact threshold: how many connection attempts (N) within what time window (T)?
**Recommended answer:** N=5 connections within 10 seconds. This is a reasonable threshold for SSH brute force: 5+ full SSH handshakes from one source to one target in 10 seconds is highly indicative of automated password guessing. Normal admin usage rarely opens more than 2-3 concurrent SSH sessions.

## Q2: Rule intent
**Question:** Should the rule detect the attack (`ATTACK`), or alert when normal behavior is violated (`SECURITY`)?
**Recommended answer:** `ATTACK` — we are detecting the attack pattern (multiple SSH connections from one source in a short window).

## Q3: Authorizations
**Question:** Should the skill open a PR when all checks pass? Should it file an mmt-dpi issue if a DPI gap is found?
**Recommended answer:** PR: NO (per eval sandbox instructions). Issue filing: NO (per eval sandbox instructions).
