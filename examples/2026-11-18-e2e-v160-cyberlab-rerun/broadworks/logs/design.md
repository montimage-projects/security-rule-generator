# Design — rule 231 broadworks_oci_xxe (Step 3)

## Plain explanation
Cisco BroadWorks parses every XML message a client sends to its Open Client Interface (OCI-P on TCP 2208, or
OCI wrapped in SOAP at `/webservice/services/ProvisioningService`) with an XML parser that resolves external
entities. An unauthenticated attacker sends an OCI message whose prolog holds a `<!DOCTYPE ...>` declaring an
external (often parameter) entity; while parsing — before any login check — the server fetches the URI, so it
reads local files and, in the "blind out-of-band" form, sends their content to an attacker-controlled host
through a second DTD. OCI-P is defined by an XML schema, not a DTD, so a DOCTYPE in a client→server OCI message
has no legitimate use (ASSUMED, user + spec R21 §3). The rule therefore alerts on any DOCTYPE in a client→OCI
message instead of looking for `SYSTEM`/`PUBLIC`, which an attacker can hide with nested entities and character
references.

## Design table

| Event | Packet | Condition | Back-ref | Window |
|---|---|---|---|---|
| 1 (COMPUTE) | TCP packet with payload | **Branch A (OCI-P raw):** `tcp.dest_port` ∈ OCI port list (env `MMT_SEC_BROADWORKS_OCI_PORTS`, default `2208`) **and** payload contains `<!DOCTYPE` encoded as ASCII/UTF-8/Latin-1, UTF-16LE/BE, UCS-4LE/BE (zero-padded stride 1/2/4) or EBCDIC (cp037/cp1047, cp500). **OR Branch B (OCI over SOAP, any port):** payload contains `processOCIMessage` or `processMessage`, and after it either (B-lit, user decision) the literal bytes `!DOCTYPE`, or (B-dec, additive) the text contains `<!DOCTYPE` once one level of XML escaping is undone (`&lt; &gt; &amp; &quot; &apos; &#N; &#xH;` decoded outside CDATA, CDATA markers dropped). | — | — |
| 2 (COMPUTE) | same packet | `(ip.src != ip.dst)` — carries the addresses into the alert (rule 67 pattern) | — | 0 ms |

Rule type: `ATTACK`, `THEN` with delay 0 (single-packet). Payload scans are bounded by `tcp.payload_len`
(length-aware, so NUL bytes in UTF-16/UCS-4 do not stop the scan).

Per-packet scan on `tcp.p_payload`; a `<!DOCTYPE` split across TCP segments (A9) is decided in Step 4
(reassembled `tcp.tcp_session_payload_up` if it is extracted and usable, else documented known miss).

## Expected false positives
- Any client→2208 message with a DTD (ASSUMED never legitimate).
- Branch B: a SOAP request to an operation literally named `processMessage` on a non-BroadWorks service whose
  body carries an escaped XML document with a DOCTYPE (rare).
- Branch B-lit (kept per the user's standing decision): a benign SOAP OCI request whose data value contains the
  text `<!DOCTYPE` reaches the wire as `&amp;lt;!DOCTYPE` and DOES alert (benign case B4b, expected FP).
- Not FPs: HTML `<!DOCTYPE html>` in HTTP (no SOAP op name); on 2208, OCI data values containing `DOCTYPE` or
  `&lt;!DOCTYPE` (B3 — no literal `<!DOCTYPE`).

## Known misses (documented, not detected)
TLS (2209/HTTPS), gzip/UTF-16 SOAP envelopes, chunked bodies split mid-pattern, XInclude (no DOCTYPE),
DOCTYPE in the outer SOAP envelope (A20, targets the SOAP stack not this CVE), OCI-P on a port not listed.
