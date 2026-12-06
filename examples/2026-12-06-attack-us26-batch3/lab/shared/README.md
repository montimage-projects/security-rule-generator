# Batch-3 shared labs (issue #91)

The lab traffic for batch 3 was built centrally by four lab builders before the rule writers started, one per technique
group, on the DGX (arm64, Docker 29.2.1) with cyberlab at 123cef8. Every lab runs on an internal Docker bridge with no
egress and a TEST-NET subnet of its own, with digest-pinned base images. Every trace passed `cyberlab verify` and the
`rule-test` capture profiles (checksum-bad, pcapng), and every marker was checked with TShark 4.2.5 (frame numbers in
each group's README).

| Group | README | Labs | Traces | Subnet |
|---|---|---|---|---|
| G1 AD, SMB, DCERPC | [G1/README.md](G1/README.md) | samba-ad (Samba 4.19.5 AD DC, realm LAB.TEST, impacket 0.12.0), caldera-http | 9 | 203.0.113.96/27 |
| G2 email and web delivery | [G2/README.md](G2/README.md) | smtp-delivery (Postfix 3.7.11 + swaks), http-delivery (Apache) | 10 | 198.51.100.0/27 |
| G3 C2, encrypted channels, cloud | [G3/README.md](G3/README.md) | g3-http-c2, g3-tls-c2, g3-faketls, g3-xmrig-stratum | 14 | 198.51.100.64/27 |
| G4 discovery, transfer, SSH | [G4/README.md](G4/README.md) | scan (nmap), snmp (net-snmp), ncexfil (netcat), tftp (tftp-hpa), ftp (vsftpd 3.0.5), dns (BIND 9.18), ssh (OpenSSH 9.6p1, Dropbear) | 24 | 198.51.100.128/27 |

- **Kinds:** `real` = the real open-source tool; `reimplementation` = a small client or server that reproduces a
  Windows-only tool's or C2 framework's documented default wire behaviour from its pinned public source (URL and commit
  in the README; no third-party source is vendored). No attack trace is crafted.
- **Inert payloads:** executables are MZ stubs with no code, the web shell and the C2 shells return fixed strings, the
  miner shares and macro documents are inert, and the lab realm, accounts and passwords are synthetic.
- **Manifests and hashes:** `G*/traces/SHA256SUMS`; the G1 and G4 manifests are in `G*/traces/`, and all four are on
  the DGX at `~/experiments/attack-us26-b3/traces/G*-MANIFEST.tsv`.
- **Correction:** the G3 FakeTLS trace was rebuilt twice to match the tool's source (report section 4.1); the committed
  trace is v3, sha256 `b88e47d059ed…`.
- **Default benign set:** not re-captured; the batch-2 capture of cyberlab's 8 `benign-noise` scenarios
  (`examples/2026-12-05-attack-us26-batch2/lab/shared/`, DGX `~/experiments/attack-us26-b2/refresh/traces/benign-noise/`)
  was replayed against every rule.

Traces the writers added on top (look-alikes, threshold probes, crafted edge cases) are under `../<engine>/<group>/`
with their own SHA256SUMS and are described in `../../rulegen/<engine>-<group>.md`.
