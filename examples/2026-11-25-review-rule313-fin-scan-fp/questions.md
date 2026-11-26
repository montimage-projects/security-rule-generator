# Questions and the answers taken

The run had no reporter to ask; each question took the recommended answer.

- Which deployment is audited? The vendored rule 313 as the deployment runs it. Its origin is `generated` (this repository's TII-SSRC-23 example, rule 238), so the original was fetched from the example and renumbered 313. It matches the deployed copy except for two comment lines.
- Where does a review of a generated rule get its baseline? The test bed has no rule 313, so both regression snapshots add the rule (`--add`) to the fork's 94 rules.
- May field captures be used? Yes, for measurement only: two short captures of the affected workstation's own traffic were taken and replayed. They stay on the review host and are described in `traces.md` in words.
- Push or open a pull request? No. The bundle is committed on a local branch; publishing waits for an explicit confirmation.
