# Third-party rule notice

The rest of this repository is Apache-2.0. The two files below are not: they are kept here as test data, under the licence of the rule they come from.

| File | What it is | Licence |
|---|---|---|
| `2010954.suricata.rules` | Emerging Threats Open rule sid 2010954 rev 6 ("ET SCAN crimscanner User-Agent detected"), copied verbatim from the ET Open ruleset for Suricata 7 | BSD, Copyright (c) 2003-2026, Emerging Threats. ET Open puts sids 2000000–2799999 under the BSD licence; the notice and disclaimer are in `LICENSE-ET-Open-BSD.txt` |
| `230.et_crimscanner_ua.xml` | the mmt-security rule converted from that rule by `suricata-to-mmt-rule` (it embeds the original rule text in its header comment) | the same BSD terms; keep `LICENSE-ET-Open-BSD.txt` with it when you redistribute it |

Source: `https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz` (`rules/LICENSE`, `rules/BSD-License.txt`; archive sha256 `40f3bfd251c076c2…` on 2026-11-18). The rule text is identical to the copy in the `ids-compare/suricata:7.0.17-etopen` image used for the run.
