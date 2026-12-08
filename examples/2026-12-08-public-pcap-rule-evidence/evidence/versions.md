# Versions

| Component | Version |
|---|---|
| Suricata | 7.0.17, image `jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51` (pinned in skills/suricata-rule-generator/scripts/suricata.sh) |
| Snort | 3.7.3.0, image `snort-rule-generator/snort:3.7.3.0` built from skills/snort-rule-generator/assets/snort.Dockerfile |
| ET Open | https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz, downloaded 2026-12-07, sha256 `314652ab080d3116c87dabbc68bf31f716b28add6377b8fb09e79cbfe62e442c` |
| Snort 3 community | https://www.snort.org/downloads/community/snort3-community-rules.tar.gz, downloaded 2026-12-07, sha256 `08b11a256ad79dd9d1f8ccd26779c5b62d3a997748ffb375be9ed59058784b41` |
| Host | macOS, Docker 29.10.1 (aarch64); replays run 2026-12-08 |

ET Open and the community ruleset are updated in place, so a later download will differ from these copies.
