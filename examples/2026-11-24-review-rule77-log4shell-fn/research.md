# Research notes — review of rule 77 (Log4Shell)

Test bed: clean upstream mmt-security v1.2.20 built in a Linux container with MMT-DPI 1.7.10, network disabled. Nothing was built or run on the host.

## 1. What the original rule does

`rules/77.log4shell_attack.upstream.xml`, property 77, type ATTACK, `THEN` with delay 0.

- Event 1: `em_check_log4shell(http.uri) || em_check_log4shell(http.user_agent)`.
- Event 2: `ip.src != ip.dst`, only there to print the addresses.
- `em_check_log4shell` URL-decodes the text, lower-cases it, removes spaces and tabs, then looks for one of 16 fixed strings with `strstr`. Each string is an obfuscated start of a lookup, ending in `ldap://` or `rmi://`.

## 2. Assumptions that can misfire

| # | Assumption in the rule | Why it fails | Class |
|---|---|---|---|
| 1 | An attacker always obfuscates the lookup | The list has no plain `${jndi:ldap://` string | logic_error |
| 2 | The 16 strings are compared with lower-cased text | Two strings contain `DOESNOTEXIST` in upper case: they can never match | logic_error |
| 3 | Only `ldap` and `rmi` are used | `dns`, `ldaps`, `iiop` and others also trigger the lookup | logic_error |
| 4 | The lookup is in the URI or the User-Agent | Log4j logs any field: any header, the body | attribute_gap |
| 5 | Every request has a URI and a User-Agent | An event is evaluated only on packets where every attribute it names is present. A request without a User-Agent is never inspected, whatever its URI holds | logic_error |
| 6 | The lookup arrives in one packet | The engine gives a rule one TCP segment at a time | state_not_observable (engine limit) |
| 7 | The description names the flaw | It cites CVE-2021-44832 (a later Log4j flaw in the JDBC appender). Log4Shell is CVE-2021-44228 | text error |

## 3. Evidence ladder

1. Supplied with the request: nothing.
2. Stock checks: one check carries rule 77 (`stock-check-77`, attack side). The 35 others are the benign side; rule 77 alerts on none of them, before or after (`regression-diff.txt`).
3. Lab captures: `lookups-10` (the attack the request describes, ten forms), `benign-http`, and four traces of other HTTP attacks that rule 77 must ignore.
4. Edited and crafted: the ten requests of `lookups-10` as ten captures (EDITED), and ten crafted traces for specific hypotheses (CRAFTED): assumption 2 (`old-list-16`), assumption 5 (`uri-no-user-agent`), assumptions 3 and 4 (`plain-ldaps-referer`, `sys-default-mixed-case`), nested forms outside the list (`date-nested-ua`), assumption 6 (`split-two-segments`, `body-second-segment`), and the false-positive risk of a wider match (`benign-jndi-words`, `benign-shell-vars`, `benign-doc-download`).

`traces.md` describes every label.

## 4. Reproduction (BEFORE counts)

From `candidates.txt`, section ORIGINAL, and `recall-guard.txt`:

- `lookups-10`: 4 alerts for 10 lookups. Caught: `lower-nested-ua`, `default-nested-ua`, `lower-upper-nested-ua`, `urlenc-default-rmi-uri`. Missed: `plain-ldap-ua`, `urlenc-ldap-uri`, `plain-rmi-ua`, `plain-dns-ua`, `env-default-ua`, `plain-ldap-other-header`.
- The complaint is reproduced: the plain User-Agent lookup gives 0 alerts, the lookup in another header gives 0 alerts.
- `old-list-16`: 14 alerts for 16 requests. The two `env` strings of the rule's own list are dead (assumption 2).
- `uri-no-user-agent`: 0. `attribute-probe.txt` shows `http.uri` extracted on 1 packet and `http.user_agent` on 0 (assumption 5).
- `benign-http`, the other benign traces and the four traces of other HTTP attacks: 0.

## 5. Root cause

`logic_error`, with an `attribute_gap` for the other headers.

- Logic: the rule matches a closed list of obfuscated strings instead of the thing itself, a `${jndi:` lookup after normalisation. Whatever is not in the list is missed, starting with the simplest form.
- Attribute: MMT-DPI declares a generic header attribute, `http.header`, but a rule cannot use it: the rule compiler stops with `Data type for http.header has not implemented yet` (`attribute-probe.txt`). No dissected attribute gives the rule an arbitrary header.
- The request bytes are available: `tcp.p_payload` with `tcp.payload_len` is extracted on the request packet, and `http.method` marks that packet (10 packets of `lookups-10`, `attribute-probe.txt`). That is the workaround used.

## 6. Candidates (all measured, `candidates.txt`)

"Crafted attacks" are the 6 crafted single-lookup traces (`uri-no-user-agent`, `plain-ldaps-referer`, `date-nested-ua`, `sys-default-mixed-case`, `split-two-segments`, `body-second-segment`). "Benign" is the 4 benign traces; the 4 traces of other rules' attacks are measured too and stay silent.

| Candidate | `lookups-10` (of 10) | Crafted attacks caught (of 6) | Benign traces alerting (of 8) |
|---|---|---|---|
| Original | 4 | 0 | 0 |
| A — extend the list (plain ldap, rmi, dns; lower-case the env strings) | 9 | 0 | 0 |
| B — normaliser on `http.uri` and `http.user_agent` | 9 | 1 (`date-nested-ua`) | 0 |
| C — normaliser on the first segment of the request | 10 | 4 | 0 |
| D — normaliser on every HTTP payload packet, both directions | 10 | 5 (adds `body-second-segment`) | 1 (`benign-doc-download`) |

- A is the smallest change. It stays a closed list: `plain-ldaps-referer` and `date-nested-ua` are missed, and it keeps assumptions 4 and 5 (`plain-ldap-other-header` 0, `uri-no-user-agent` 0 although its list now holds that string).
- B removes the list but keeps assumptions 4 and 5: same two zeros.
- C reads the bytes of the request segment, so the URI and every header are covered and a missing User-Agent no longer matters. It misses what is not in that segment.
- D also catches a body sent in a later segment, but it runs on every HTTP payload packet in both directions and alerts when a server reply quotes the string: 1 false alert on `benign-doc-download`. A reply that echoes the request would also double the alerts. Rejected.

C is chosen. The normaliser, in one pass over at most `tcp.payload_len` bytes:

1. URL-decode, `+` to space, lower case, drop spaces and tabs (same as the original).
2. On each `}` that closes a nested `${…}`, replace the lookup by what it yields: `${a:-b}` → `b`; `${a:b}` → `b` without surrounding quotes; `${a}` → nothing.
3. As soon as the text of an open `${` starts with `jndi:`, report a match. No protocol list, no closing brace needed (the original strings did not need one either).
4. More than 16 open `${` at once is reported as a match rather than followed.

A request with no `$` and no `%24` leaves after a single scan, without allocation. Otherwise one buffer of the segment size is allocated and freed on every path.

## 7. Stock check classes (`regression-classes.txt`)

| Check | Class | Why |
|---|---|---|
| `77.log4shel_ldap_uri_params_ev0_1request` | attack | The upstream capture of a real Log4Shell exploit; its first request holds the lookup. Rule 77 must keep its alert. |

## 8. Not measured

- Run time of the fixed rule against the original (no timing was taken).
- TLS traffic, HTTP/2, HTTP on a port the DPI does not classify as HTTP.
- A segment larger than the capture snap length.
- Double URL-encoding (`%2524`), Unicode case tricks (for example `${upper:ı}` for `i`) and lookups that need the server's real environment values.
