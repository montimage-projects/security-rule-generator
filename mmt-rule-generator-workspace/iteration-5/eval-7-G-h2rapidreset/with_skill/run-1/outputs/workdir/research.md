# Research — CVE-2023-44487 (HTTP/2 Rapid Reset)

## Source
`scripts/fetch_intel.py CVE-2023-44487` — cve.org API + NVD fallback

## Description
The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

## Network-Observable Indicators

| # | Indicator | Source |
|---|-----------|--------|
| 1 | Protocol: HTTP/2 (h2), typically on TLS port 443 or cleartext 80 | CVE record |
| 2 | HTTP/2 SETTINGS frame exchanged during connection preface | nghttp2 RFC 7540 |
| 3 | HTTP/2 HEADERS frame (stream initiation) | nghttp2 RFC 7540 |
| 4 | HTTP/2 RST_STREAM frame with error code NO_ERROR (0x0) sent immediately after HEADERS | CVE record + Cloudflare blog |
| 5 | Very high rate of RST_STREAM frames from a single source (hundreds to thousands per second) | Google Cloud blog — peak 398M rps |
| 6 | Short-lived streams: HEADERS → RST_STREAM within milliseconds | Cloudflare technical breakdown |
| 7 | No corresponding HTTP/2 DATA or response frames for most streams | CVE record |
| 8 | HTTP/2 GOAWAY frames may be sent by server in response to stream exhaustion | nghttp2 PR #1961 |

## Attack Variants
- **Variant A (basic)**: Single client sends rapid HEADERS + RST_STREAM cycles
- **Variant B (distributed)**: Multiple clients coordinate rapid resets (DDoS amplification)
- **Variant C (with data)**: HEADERS with small body + RST_STREAM (tests body handling)

## Evidence Plan
- **No pcap in repo** — no matching pcap found in `check/pcap` or `rules/*.xml`
- **Plan**: Generate lab traffic using Docker — run a vulnerable HTTP/2 server (e.g., nghttp2 or Caddy) and attack with a Python PoC tool
- **Benign traffic**: Normal HTTP/2 requests to the same server for false-positive comparison

## References
- https://www.cve.org/CVERecord?id=CVE-2023-44487
- https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/
- https://cloud.google.com/blog/products/identity-security/how-it-works-the-novel-http2-rapid-reset-ddos-attack
- https://github.com/nghttp2/nghttp2/pull/1961
