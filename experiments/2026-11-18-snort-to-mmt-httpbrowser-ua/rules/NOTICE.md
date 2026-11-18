# Third-party rule notice

The rest of this repository is Apache-2.0. The two files below are not: they are kept here as test data, under the licence of the rule they come from.

| File | What it is | Licence |
|---|---|---|
| `42886.snort.rules` | Snort 3 Community Ruleset rule gid 1 sid 42886 rev 4 ("MALWARE-CNC HttpBrowser User-Agent outbound communication attmept"), copied verbatim | GNU GPL v2 (the Community Ruleset's licence); full text in `LICENSE-GPL-2.0.txt` |
| `230.mal_httpbrowser_ua.xml` | the mmt-security rule converted from that rule by `snort-to-mmt-rule` (a derived work: it embeds the original rule text in its header comment) | GNU GPL v2, as above |

The sensitivity mutants in `../sensitivity/` are modified copies of `230.mal_httpbrowser_ua.xml` and are under the same GPL v2 terms.

Source: `https://www.snort.org/downloads/community/snort3-community-rules.tar.gz` (`snort3-community-rules/LICENSE`, copied here unchanged as `LICENSE-GPL-2.0.txt`; archive sha256 `6d098851c9df4e8e…` on 2026-11-18).
