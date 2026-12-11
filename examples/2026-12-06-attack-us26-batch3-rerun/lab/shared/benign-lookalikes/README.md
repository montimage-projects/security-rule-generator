# Look-alike benign scenarios (cyberlab #77)

Exported with `cyberlab export` from the improved `benign-noise` lab (branch `feat/77-80-us26-batch3-labs`) on the DGX.
Real tools, no egress: `dns-cdn` (BIND, several short-TTL A records rotating between queries), `rdp-tls` (xrdp +
rdesktop, TLS without SNI, self-signed certificate), `tls-nosni` (TLS by IP to a self-signed server), `http-exe-download`
(plain-HTTP download of an inert PE stub). Each pcap has its `.verify.json`, `.provenance.json` and a `.md` trace document;
hashes in SHA256SUMS. Rule-class tags (`dns-heuristic`, `tls-heuristic`, `file-download-policy`) are in the skills'
`references/lab-traffic.md`.
