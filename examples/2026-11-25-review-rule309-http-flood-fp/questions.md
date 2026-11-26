# Questions and the answers taken

The run had no reporter to ask; each question took the recommended answer.

- Which deployment is audited? The vendored rule 309 as the deployment runs it. Its origin is `generated` (this repository's TII-SSRC-23 example, rule 234), so the original was fetched from the example and renumbered 309. It matches the deployed copy except for two comment lines.
- Where does a review of a generated rule get its baseline? The test bed has no rule 309, so both regression snapshots add the rule (`--add`) to the fork's 94 rules.
- May the workstation's own traffic be generated for the benign captures? Yes, ordinary traffic only: apt in throwaway Ubuntu containers on the workstation, against the public Ubuntu mirrors it already uses, during the captures. Every flood was generated in the isolated lab only. Tailscale was not touched: its captive-portal check is in the capture because the daemon runs it on its own.
- The field captures never reached the threshold. How is the complaint reproduced? With edited traces made of the captures' own packets, overlapped in time the way the field alerts imply (two Tailscale daemons checking in the same seconds; apt during a check; two apt runs at once).
- Push or open a pull request? No. The bundle is committed on a local branch; publishing waits for an explicit confirmation.
