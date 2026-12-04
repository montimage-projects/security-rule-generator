# mmt-security rule syntax and patterns

Read this in Step 5 (write the rule) and Step 6 (diagnose a failing test). Source of truth: `src/lib/rule.c` (parser), `src/lib/expression.c` (types), `doc/rule.md`, `rules/*.xml`.

Contents: [File skeleton](#file-skeleton) · [Property and operator](#property-and-operator) · [Events and expressions](#events-and-boolean-expressions) · [Data types](#data-types-seen-by-a-rule) · [Embedded functions](#embedded-functions) · [Patterns](#patterns-copy-the-closest-one) · [Performance](#performance-rules) · [Troubleshooting](#troubleshooting)

## File skeleton

File name: `rules/<id>.<short_name>.xml` (`short_name` = snake_case or dotted, e.g. `231.ssh_bruteforce.xml`). One file may hold several `<property>` elements, but one rule per file is the convention for new rules.

```xml
<beginning>
<!-- Property <id>: <one-line purpose>. Source: <CVE/ATT&CK/URL>. Evidence pcap: check/pcap/<id>.<short_name>.pcap -->
<property value="THEN" delay_units="s" delay_min="0" delay_max="0" property_id="<id>" type_property="ATTACK"
    description="<what is detected, in one sentence; this text is printed in every alert>">
    <event value="COMPUTE" event_id="1" description="<context>" boolean_expression="(...)"/>
    <event value="COMPUTE" event_id="2" description="<trigger>" boolean_expression="(...)"/>
</property>
<embedded_functions><![CDATA[
// optional C code: static inline helpers prefixed em_, plus optional void on_load(){} / void on_unload(){}
]]></embedded_functions>
</beginning>
```

The root tag is `<beginning>`. `<embedded_functions>` may sit before or after the properties.

## Property and operator

`<property>` and `<operator>` share the same attributes and both take **exactly two children** (context, then trigger) unless `value="COMPUTE"`, which takes exactly one `<event>` and no delay.

| Attribute | Values | Meaning |
|---|---|---|
| `value` | `THEN` (default for multi-event), `BEFORE`, `AND`, `OR`, `NOT`, `COMPUTE` | relation between child 1 (context) and child 2 (trigger) |
| `delay_units` | `Y M D h m s ms mms` | unit of `delay_min`/`delay_max` (`mms` = microseconds) |
| `delay_min`, `delay_max` | integer, optional `+` or `-` suffix (`0+` = strictly after) | time window in which the trigger must follow the context; never negative (use `BEFORE`) |
| `counter_min`, `counter_max` | integer | parsed and bounds-checked (`Error 13db`) but **never applied**: the engine's packet counter is not updated (`src/lib/mmt_fsm.c` keeps the updates commented out, upstream and fork — measured in `examples/2026-11-30-engine-counters-multiplicity/`). Do not use them — express the window with `delay_min`/`delay_max` or count packets in an `em_` function |
| `property_id` | unsigned int, unique across `rules/*.xml` | rule id printed in alerts (`scripts/next_rule_id.sh`) |
| `type_property` | `ATTACK`, `EVASION`, `SECURITY`, `TEST` | changes the verdict, see below |
| `description` | text | printed in every alert |
| `if_satisfied` | name of an `em_` C function | reactive callback, see `doc/rule.md` §3 |
| `keep_state`, `if_not_satisfied` | rarely used | see `src/lib/rule.c` |

**Verdict by type** (`doc/verdict.md`): for "if context then trigger":

| type | context + trigger matched | context matched, trigger not in window |
|---|---|---|
| `ATTACK`, `EVASION` | `detected` (alert) | nothing |
| `SECURITY` | nothing | `not_respected` (alert) |
| `TEST` | `respected` | `not_respected` |

Choose `ATTACK` when the rule matches attack behaviour; `SECURITY` when the rule states what normal traffic must do and alerts on a violation (e.g. "every SYN gets a SYN-ACK within 3 s"); `EVASION` for evasion techniques (fragmentation, odd flags).

## Events and boolean expressions

```xml
<event value="COMPUTE" event_id="2" description="SYN-ACK reply"
       boolean_expression="((tcp.flags == 18)&amp;&amp;((ip.src == ip.dst.1)&amp;&amp;(ip.dst == ip.src.1)))"/>
```

- `event_id` values are unique inside one property and numbered 1..N in document order.
- **XML escaping is mandatory** inside attributes: `&&` → `&amp;&amp;`, `<` → `&lt;`, `>` → `&gt;`. `||` needs no escape.
- **Parenthesise every binary operation**: the parser is not precedence-aware; write `((a == 1)&amp;&amp;((b == 2)&amp;&amp;(c == 3)))`, nesting to the right as the existing rules do.
- Operators: `== != < > <= >=`, `&&`, `||`, arithmetic `+ - * /`. Constants: numbers, `'single-quoted strings'`, `true` (=1), `false` (=0).
- `proto.att` reads the attribute from the current packet. `proto.att.N` reads it from the packet that matched **event N** of the same rule instance (e.g. `ip.src.1`). Use back-references to tie events to the same flow/host.
- **Implicit filter:** an event is evaluated only on packets where every `proto.att` it names is present with a non-zero-length value. `(tcp.flags == 2)&amp;&amp;(tcp.syn == 1)` is faster than `(tcp.flags == 2)` alone because few packets have `tcp.syn`. `#is_exist(proto.att)` removes that attribute from the filter (the event then runs on every packet).
- **Upstream drops zero-valued TCP flags.** Montimage/mmt-security additionally discards the nine TCP flag attributes (`tcp.flags`, `tcp.fin`, `tcp.syn`, `tcp.rst`, `tcp.psh`, `tcp.ack`, `tcp.urg`, `tcp.ece`, `tcp.cwr`) when their value is 0 (`src/lib/message_t.c:158`, Montimage/mmt-security#28 open), so `tcp.flags == 0` or `tcp.ack == 0` silently never matches there; the fork removed the filter (fork PR #11). Compare whole masks — `(tcp.flags == 2)` for a SYN-only packet, `(tcp.flags == 4)` for RST — so the rule works on both engines; a NULL-scan-style condition (`tcp.flags == 0`, `tcp.ack == 0`, e.g. rule 42) works only on the fork.
- **One alert per completed instance.** A k-event `THEN` chain alerts once for every completed chain of k packets inside the window: over a run of N consecutive matching packets that is N − k + 1 alerts (measured on the fork build — 2-event and 3-event scan chains over 5 and 10 SYN probes gave 4, 3, 9 and 8 alerts; each new packet slides the chain one step. Rules, pcaps and commands: `examples/2026-11-30-engine-counters-multiplicity/`). Never compare raw alert counts between rules with different chain lengths.
- Alerts print the attributes each event names. A second event `(ip.src != ip.dst)` is the usual way to add the IP pair to the alert of a single-packet signature.

## Data types seen by a rule

Run `scripts/dpi_lookup.py check proto.att` to get the DPI type, then map it:

| DPI type (`mmt_dpi.h`) | In expressions | C parameter type in `em_` functions |
|---|---|---|
| `MMT_U8/U16/U32/U64_DATA`, `MMT_DATA_PORT`, `MMT_DATA_CHAR`, `MMT_DATA_FLOAT` | number | `double` |
| `MMT_HEADER_LINE`, `MMT_STRING_DATA`, `MMT_STRING_LONG_DATA`, `MMT_STRING_DATA_POINTER` | string (compare with `'...'` or `#strstr`) | `const char *` |
| `MMT_DATA_IP_ADDR`, `MMT_DATA_IP6_ADDR`, `MMT_DATA_MAC_ADDR` | binary; compare only with another address attribute (`ip.src == ip.dst.1`) | `const void *` (4, 16 or 6 bytes; see `rules/39.tor.ip.xml` for IPv4 parsing) |
| `MMT_DATA_POINTER` `p_payload`/`p_data` | binary | `const void *` / `const char *` — **not** NUL-terminated by the protocol: bound every scan with `<proto>.payload_len` / `data_len` |
| `MMT_DATA_TIMEVAL` (`meta.utime`, `*_packet_time`) | binary | `const struct timeval *` (see `rules/95.*.xml`) |
| `MMT_STATS`, `MMT_DATA_PATH`, arrays, others | unsupported or binary | avoid unless an existing rule shows the pattern |

## Embedded functions

- Prefix every function `em_` and declare it `static inline` (`doc/rule.md` §2.2, §6). Call it as `#em_name(proto.att, ...)` and compare the result: `(#em_check(http.uri) == 1)`.
- Pre-included headers: `string.h stdio.h stdlib.h mmt_lib.h pre_embedded_functions.h`. Add `#include <ctype.h>`, `<math.h>`, ... yourself — a missing header is a `-Werror` failure (implicit declaration), and without `-Werror` it becomes a **runtime crash** (undefined symbol). Standard C functions can be called directly: `(#strstr(http.user_agent, 'sqlmap') != 0)`.
- Read configuration (thresholds, allow-lists) once in `void on_load()` from an environment variable named `MMT_SEC_<TOPIC>_<NAME>`, log it with `mmt_info`, and keep a safe default (`rules/95.*.xml`, `rules/79.*.xml`).
- GNU extensions are unavailable to generated code: `memmem` and friends are not declared (no `_GNU_SOURCE`), so calling one fails `-Werror` as an implicit declaration — and crashes at runtime without `-Werror`. Shipped rules carry their own bounded scan instead.
- Payload scans take the length as a second parameter (tested pattern — a hand-rolled bounded scan, as rules 250–253 use, never `memmem`):

  ```xml
  boolean_expression="(#em_find_jndi(tcp.p_payload, tcp.payload_len) == 1)"
  ```

  ```c
  static inline int em_find_jndi( const void *payload, double len ){
      const char *haystack = payload, *needle = "%3A%3A-j";
      size_t i, n = (size_t) len, m = 8;
      if( haystack == NULL || n < m ) return 0;
      for( i = 0; i + m <= n; i++ )
          if( memcmp( haystack + i, needle, m ) == 0 ) return 1;
      return 0;
  }
  ```

- Prefer a dissected field (`http.uri`, `http.user_agent`) over the payload when `probe_attrs.sh` shows it extracted: it is decoded per message and cheaper.
- No heap allocation per packet when avoidable; if you `malloc`, `free` on every path. Never call `system()` or network functions from a detection rule.
- Static counters in an `em_` function are shared by all flows and threads: key them by flow or document the approximation in the rule comment.
- State the rule learns from the traffic (a baseline, a seen-before set) belongs in a two-event rule with `delay_max="0"`, `em_` call last in event 2: there event 2 runs once per packet, while with `delay_max > 0` it runs once per pending instance (measured 91 against 346 calls on the same trace). Keep the tables fixed-size and log an overflow count in `on_unload()` (`references/learn-then-detect.md`).
- State one property writes and another reads (a host tag) works only inside one XML file: its properties compile into one `.so` and share the embedded statics, and run in file order on a packet (`references/host-tagging.md`).

## Patterns (copy the closest one)

| Attack shape | Pattern | Example rule |
|---|---|---|
| One packet carries a signature (payload, URI, header, bad field value) | `THEN`, delay 0, event 1 = signature, event 2 = `(ip.src != ip.dst)` for addresses | `13.datainSYN.xml`, `77.log4shell_attack.xml`, `54.EICARvirusTCP.xml` |
| Protocol field out of spec | `COMPUTE` or `THEN` delay 0 with range checks | `59.bogus_ip_version.xml`, `200..229` (DICOM) |
| Request then malicious/abnormal reply | `THEN` with back-references `ip.src == ip.dst.1` and a short window | `4.arp.xml` |
| Repetition / brute force / scan (N attempts in T) | nested `<operator value="THEN">` chains, each event back-referencing event 1, window = T | `1.ssh.xml`, `26.proto_scan.xml`, `56.syn_flooding.xml` |
| Rate threshold (flood, DoS) | `COMPUTE`/`THEN` + `em_` counter over `meta.utime` windows, threshold from env var | `95.5g_dos_total_ngap_initialuemessage.xml`, `20.icmp_flood.xml` |
| Expected answer missing (security property) | `type_property="SECURITY"`, `THEN`, trigger = the expected answer | `56.syn_flooding.xml` (attack form), test/xml SECURITY rules |
| Something must have happened before | `value="BEFORE"` | `test/xml/5.before_new.xml` |
| Known-bad list (IPs, domains, user agents) | `em_` lookup table | `39.tor.ip.xml`, `34.DoS_UserAgentStr.xml` |
| Deviation from a learned baseline (new IP–MAC binding, first contact with a host or port, rate above the host's own) | `THEN`, delay 0, event 2 = `em_` that learns during a window then checks, bounded static table | `references/learn-then-detect.md` (rules 295–299 in `examples/2026-12-04-learn-then-detect/`) |
| Flag what a detected host does next (relayed MitM frames, an infected device's later traffic) | two delay-0 properties in one file: the detector's `em_` tags the host (MAC or IPv4) with an expiry, a tag property with its own id alerts on later packets from or to it | `references/host-tagging.md` (rules 300–303 in `examples/2026-12-04-host-tagging/`) |

## Performance rules

- Put the most selective condition first in event 1; the context event runs on every packet that has its attributes.
- Keep `delay_max` as small as the attack allows: every context match opens a rule instance kept alive for `delay_max`, and a long window keeps more pending instances (state memory) and can correlate unrelated flows. Rule of thumb for machine-speed attacks (scans, floods): the slowest plausible packet spacing of the attack plus a small margin — seconds, not minutes (rule of thumb from the external review folded in via #71). Delay 0 = simple rule, verified without instances (~20× cheaper, `doc/rule.md` §6).
- Prefer DPI attributes to payload scanning; when you must scan, bound by length and return early.

## Troubleshooting

| Symptom (output of `scripts/test_rule.sh`) | Cause | Fix |
|---|---|---|
| `Error: mmt_sec_standalone crashes on baseline traffic` (exit 1) | stale or ABI-mismatched engine binary — the checkout's prebuilt `mmt_sec_standalone` shadows the image's tools | rebuild inside the container: `make compile_rule rule_info standalone` in the checkout, or use `mmt-rulegen-dev:local`; never a rule fix |
| `fatal error: plugin_header.h` (FAIL compile) | generated code's includes unresolved — the container has no `/opt/mmt/security/include` | stage `src/lib/*.h src/dpi/*.h` into `/opt/mmt/security/include` (SKILL.md Prerequisites) |
| `implicit declaration of function 'memmem'` (FAIL compile) | GNU extension, no `_GNU_SOURCE` in generated code | use the bounded `memcmp` scan above — shipped rules never call `memmem` |
| `HALT_SEC: Error 2: Attribute x.y has not implemented yet` | attribute or protocol name unknown to this DPI build | `dpi_lookup.py check x.y`; use the suggested name, or it is a DPI gap (`references/dpi-gap.md`) |
| `Error 13g: Require 2 <event>` / `Do not expect trigger for operator COMPUTE` | wrong child count for the `value` | THEN/BEFORE/AND/OR/NOT need 2 children; COMPUTE needs 1 and no delay |
| `Error 13da: delay_min must not be greater than delay_max` | window inverted | fix the numbers; `0+` counts as slightly more than 0 |
| `xmllint` error `xmlParseEntityRef` | raw `&&` or `<` in an attribute | escape as `&amp;&amp;`, `&lt;` |
| `warning: implicit declaration of function` (FAIL compile) | missing `#include`, typo in `#em_` name, or function defined after use without prototype | add the header / fix the name / define before use |
| `undefined symbol` at runtime, `mmt_sec_standalone` exit ≠ 0 | a rule built without `-Werror` calls an undefined function | always build through `test_rule.sh` |
| PASS compile, 0 alerts on the attack pcap | attribute never extracted (run `probe_attrs.sh`), wrong constant/units, window too short, back-reference to the wrong event, traffic on a non-standard port so DPI never classified the protocol | probe the attributes, print values via a TEST copy of the rule, widen the window, check classification |
| Alerts on the benign pcap | condition too loose | add the discriminating field; tie events with back-references; raise the threshold |
| Many duplicate alerts for one attack | each packet re-triggers | expected for packet signatures; for flows consider `-g` at deployment, or a stricter context |
| A `counter_min`/`counter_max` window is ignored: the rule alerts as if the attributes were absent | those attributes are parsed but never applied — the engine's counter updates stay commented out in `src/lib/mmt_fsm.c` | express the window in time (`delay_min`/`delay_max`), or count packets in an `em_` function |
