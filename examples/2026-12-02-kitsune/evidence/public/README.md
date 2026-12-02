# Public rulesets replayed for comparison

Downloaded 2026-12-02 on lg-montimage into `~/experiments/kitsune/public/`, replayed on the same
9 full captures with the same harness (`run_one.sh <ruleset>`) and scored by the same `score.py`.
None of them is tuned or edited, except where noted.

| Ruleset (`run_one.sh` name) | Source | sha256 of the download | Rules loaded | Engine |
|---|---|---|---|---|
| `comm-snort` | Snort 3 community rules, https://www.snort.org/downloads/community/snort3-community-rules.tar.gz | 1f5f29b0292454bcbf320e81b840f0723b70c03be4e1ae4c1e1dbf3c17772034 | 4,041 (every `alert` line; the skill's lint flags 23 flowbits set but never checked, harmless) | Snort 3.7.3.0 |
| `snort-inspectors` | Snort's own `port_scan` (gid 122) and `arp_spoof` (gid 112) inspectors, as configured in the image's `snort.lua` (`default_med_port_scan`, `arp_spoof = { }`), alerting through `ips = { enable_builtin_rules = true }`. Other built-in gids are dropped (decoder event 116:6 fires on every 200-byte-cut frame) | n/a | built-in | Snort 3.7.3.0 |
| `suricata-events` | The event rules shipped in the Suricata 7.0.17 image (`/usr/share/suricata/rules/*.rules`: decoder, stream, app-layer, tls, http …). The Modbus, DNP3 and ENIP rules are dropped: those parsers are disabled in the default config, so they fail to load | 6e72793222ed4258b3b8fbe9eeb3a78ee0ddb6a6e10e4cb37e478a543aa8f34a (concatenated file) | 369 | Suricata 7.0.17 |
| `hunting-suricata` | Travis Green's hunting rules, https://raw.githubusercontent.com/travisbgreen/hunting-rules/master/hunting.rules | 19fd3bd63d6852a1b7e25af3690fa564ebded3cd45df9a9e1eb8f8d38ec694ab | 256 enabled of 287 | Suricata 7.0.17 |
| `pt-suricata` | Positive Technologies AttackDetection, https://raw.githubusercontent.com/ptresearch/AttackDetection/master/pt.rules.tar.gz | 0b93012f5f958f8b8d91a8f2bd54424f54866d002ffed4423737258e862aea7a | 186 | Suricata 7.0.17 |

All Suricata sets run with `HOME_NET=[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]`, `EXTERNAL_NET=any`,
as the ET Open re-run. ET Open (53,116 rules) is in `../et-open/`.

Looked at, not run:
- **ET Open for Snort** (`rules.emergingthreats.net/open/snort-2.9.0/`, `snort-edge/`): Snort 2 syntax, and the
  same signatures as the ET Open Suricata set already replayed.
- **Talos registered and subscriber rules**: need an oinkcode (a snort.org account); not downloaded.
- **abuse.ch SSLBL JA3 rules**: botnet C2 TLS fingerprints, which none of these captures contain.
