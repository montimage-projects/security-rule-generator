# MMT-DPI request: <proto> <attribute(s)> for mmt-security rule <id>

**Requested by:** mmt-security rule `<id>.<short_name>` (<attack name / CVE / ATT&CK id>)
**MMT-DPI version checked:** <SDK version noted in Step 0 (the compiled-in version of /opt/mmt/dpi/lib/libmmt_core.so, header `VERSION` only if the library is absent), not the src/dpi/mmt_dpi.h stamp>
**Status in mmt-security:** rule blocked | rule shipped with workaround (<describe>)

## Why

<2–3 sentences: the attack, why detecting it needs these fields, what the workaround misses.>

## Protocol

- Name / spec: <protocol>, <RFC or spec section + URL>
- Transport and ports: <TCP/UDP/SCTP>, default <ports>
- Current DPI support: <unknown protocol | classified only (generic attributes) | dissected, missing fields below>

## Requested attributes

| Attribute | MMT data type | Message(s) carrying it | Location / parsing rule | Example values |
|---|---|---|---|---|
| `<proto>.<att>` | `MMT_U16_DATA` | <message type> | <offset, length, encoding, or rule> | <values seen in the pcap> |

## Evidence

- pcap: `<path in mmt-security or URL>` (SHA-256 `<hash>`)
- Packets: <numbers> — `tshark -r <pcap> -V -Y '<filter>' -c 3` excerpt:

```
<excerpt showing the fields>
```

## Intended rule

```xml
<the draft rule using the requested attributes>
```

## Acceptance check

With the new MMT-DPI installed and `make gen_dpi` run in mmt-security:

```bash
skills/mmt-rule-generator/scripts/probe_attrs.sh <pcap> <proto>.<att> ...
```

reports a count > 0 for every attribute, with the example values above.
