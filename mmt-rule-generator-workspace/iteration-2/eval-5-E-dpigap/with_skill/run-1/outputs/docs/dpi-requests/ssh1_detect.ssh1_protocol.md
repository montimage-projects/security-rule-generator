# MMT-DPI request: ssh protocol_version, client_identification for mmt-security rule ssh1_detect

**Requested by:** mmt-security rule `ssh1_detect.ssh1_protocol` (Detect SSH-1 obsolete protocol negotiation)
**MMT-DPI version checked:** MMT-DPI v1.10.1 (96663927)
**Status in mmt-security:** rule BLOCKED — DPI gap, no payload-scanning workaround permitted

## Why

SSH-1 is a deprecated version of the SSH protocol (RFC 4253). SSH-1 clients send an identification string starting with `SSH-1.` as the very first packet of the TCP connection. Detecting this requires extracting either the SSH protocol version or the full client identification string as a structured DPI attribute. Without it, the only option is to scan `p_payload` for the string prefix, which is a payload-scanning workaround that the user explicitly prohibited.

## Protocol

- Name / spec: SSH (Secure Shell), RFC 4253 Section 4.2 — "The server and the client MUST send the identification string as the very first packets of the protocol exchange."
- Transport and ports: TCP, default port 22
- Current DPI support: SSH is classified (proto_id=340) but only provides raw payload pointers (`p_payload`, `p_data`, `p_hdr`) and counters. No protocol version or client identification string is extracted.

## Requested attributes

| Attribute | MMT data type | Message(s) carrying it | Location / parsing rule | Example values |
|---|---|---|---|---|
| `ssh.protocol_version` | `MMT_STRING_DATA` | Client identification string (first packet) | Parse first packet payload; extract version prefix before first `-` | `SSH-1.5`, `SSH-1.99`, `SSH-2.0` |
| `ssh.client_identification` | `MMT_STRING_DATA` | Client identification string (first packet) | Full identification string as sent by client | `SSH-1.5-OpenSSH_3.9`, `SSH-1.99-MySSH_2.0` |

## Evidence

- pcap: `check/pcap/2.ssh.pcap` (SSH-2 traffic, for comparison)
- Attack pcap needed: SSH-1 client identification string capture

## Intended rule

```xml
<beginning>
<!-- Detect SSH-1 protocol negotiation (obsolete protocol) -->
<property value="ALERT" property_id="N" type_property="ATTACK"
    description="SSH-1 protocol negotiation detected (obsolete protocol version)">
    <operator value="COMPUTE" event_id="1"
             description="SSH-1 client identification string">
        <event value="COMPUTE" event_id="1"
               description="SSH-1 protocol version in client identification"
               boolean_expression="((ssh.protocol_version == 'SSH-1.'))"/>
    </operator>
</property>
</beginning>
```

## Acceptance check

With the new MMT-DPI installed and `make gen_dpi` run in mmt-security:

```bash
skills/mmt-rule-generator/scripts/probe_attrs.sh check/pcap/2.ssh.pcap ssh.protocol_version ssh.client_identification
```

reports a count > 0 for every attribute, with the example values above.
