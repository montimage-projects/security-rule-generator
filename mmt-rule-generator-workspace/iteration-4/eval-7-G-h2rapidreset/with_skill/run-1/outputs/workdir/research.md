# Research — CVE-2023-44487 (HTTP/2 Rapid Reset)

## CVE Summary
Source: https://www.cve.org/CVERecord?id=CVE-2023-44487

The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

## Attack Description
In HTTP/2, a client can open a new stream by sending a HEADERS frame (frame type 1) with the END_STREAM flag not set (indicating a request body will follow). The server allocates resources for this stream. The attacker then immediately sends a RST_STREAM frame (frame type 3) on the same stream ID, canceling it. By repeating this at high rate — thousands per second — the server's stream table and associated resources are exhausted. The attack was used in DDoS attacks peaking above 398 million requests per second (Google Cloud, Oct 2023).

## Network-Observable Indicators

| # | Indicator | Protocol/Field | Source |
|---|-----------|---------------|--------|
| 1 | HTTP/2 HEADERS frame (type=1) | http2.type == 1 | HTTP/2 RFC 7540 §6.2 |
| 2 | HTTP/2 RST_STREAM frame (type=3) | http2.type == 3 | HTTP/2 RFC 7540 §6.4 |
| 3 | Same stream_id in both frames | http2.header_stream_id / http2.payload_stream_id | HTTP/2 RFC 7540 §5.1 |
| 4 | Very short time window between frames | meta.utime (time delta) | Google Cloud blog, nghttp2 fix |
| 5 | RST_STREAM payload contains 4-byte error code | http2.payload_data (first 4 bytes = error code) | HTTP/2 RFC 7540 §6.4 |

## Attack Variants

| Variant | Description | Detectability |
|---------|-------------|---------------|
| Basic rapid reset | HEADERS → RST_STREAM on same stream_id, < 100ms gap | Detectable via DPI frame types |
| High-rate flood | Thousands of pairs per second from same source | Requires rate counter (future enhancement) |
| Multi-stream parallel | Many streams opened in parallel, each rapidly reset | Detectable as multiple pairs from same source |
| TLS-encrypted | All traffic over TLS 1.3 | NOT detectable on wire (encrypted) |

## Evidence Plan
- **No existing evidence pcap** in check/pcap/ for HTTP/2.
- **Lab generation required**: Deploy an HTTP/2 server in Docker, generate rapid-reset traffic using a Python HTTP/2 client (h2 library), and capture with tcpdump.
- **Benign pcap**: Normal HTTP/2 request/response flow captured from the same lab.

## Benign Traffic
- Normal HTTP/2 GET request: HEADERS frame followed by DATA frames, no RST_STREAM.
- Will be captured from the lab server during normal operation.

## Key References
- https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/
- https://aws.amazon.com/security/security-bulletins/AWS-2023-011/
- https://cloud.google.com/blog/products/identity-security/how-it-works-the-novel-http2-rapid-reset-ddos-attack
- https://github.com/nghttp2/nghttp2/pull/1961 (fix in nghttp2)
- https://github.com/bcdannyboy/CVE-2023-44487 (PoC repository)
