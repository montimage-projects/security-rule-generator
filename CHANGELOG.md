# Changelog

## v0.1.0 — 2026-11-20

First release: **SecRulgen** — agent skills that write tested network-detection rules for mmt-security, Snort 3 and Suricata 7, and convert Snort and Suricata rules into mmt-security rules.

### Features
- Add `mmt-rule-generator` skill: attack description, CVE or ATT&CK id → tested mmt-security XML rule @luongnv89
- Add `snort-rule-generator` skill for Snort 3 rules (#9, #12) @luongnv89
- Add `suricata-rule-generator` skill for Suricata 7 rules (#8, #15) @luongnv89
- Add `snort-to-mmt-rule` skill: convert Snort 3 (or Snort 2) rules to mmt-security (#11, #14) @luongnv89
- Add `suricata-to-mmt-rule` skill: convert Suricata rules to mmt-security (#10, #13) @luongnv89
- Lease lab traffic from the cyberlab skill instead of built-in Docker labs (#4) @luongnv89
- Compare generated rules with existing rules and external traces before finalizing (#33, #38) @luongnv89
- mmt-rule-generator: read the DPI version from the SDK, keep run artifacts in the checkout, confirm before opening PRs/issues (#27) @luongnv89
- Add landing page and rule catalog (#24) @luongnv89
- Worked examples: Danfoss StoreView auth bypass (run 230), BroadWorks OCI-P XXE including an OCI-P MMT-DPI plugin variant that catches split-segment DOCTYPE (runs 231/232), and an end-to-end cyberlab rerun (#1, #2, #6, #22) @luongnv89
- Worked examples: TII-SSRC-23 three-engine evaluation with flow-level validation, full-pcap report, comparison against public rulesets (ET Open, Snort community) and an interactive attribution report (#29, #30, #31, #32) @luongnv89
- Worked example: Cisco Expressway CVE-2026-76466 three-engine run bundle (#39) @luongnv89

### Bug Fixes
- `suricata-to-mmt-rule`: grade `dsize`, `bsize` and ports per protocol instead of marking them COMPLETE on icmp/udp/ip rules (#16, #17) @luongnv89
- `snort-rule-generator`: fail fast on classic content modifiers and document Snort 3 content parameters (#43) @luongnv89
- `mmt-rule-generator`: add an engine sanity gate (opaque SIGSEGV on ABI-mismatched `mmt_sec_standalone`) and a stale-expect guard in `add_check.sh` (#35, #36, #44) @luongnv89
- Check that `asm deps` exists before use (asm 2.7.0 lacks it) and fall back to a local cyberlab checkout (#45) @luongnv89
- `mmt-rule-generator`: align the no-cyberlab fallback wording with external-trace testing (#40) @luongnv89
- Renumber the BroadWorks OCI-P XXE example rule from 231 to 232 (#26) @luongnv89

### Documentation
- Add the SecRulgen logo set and a theme-independent banner in the README (#20, #21, #23) @luongnv89

### Other Changes
- Rename the repository to `security-rule-generator` and move the skills under `skills/` (#18) @luongnv89
- Ignore local agent skill installs (`.agents`, `.claude`, `.hermes`) (#42) @luongnv89
- Add agents skill copy, local settings and experiment screenshots @luongnv89

### New Contributors
- @luongnv89 made their first contribution in #1

**Full Changelog**: https://github.com/luongnv89/security-rule-generator/commits/v0.1.0
