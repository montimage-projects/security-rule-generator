# MMT-DPI field requests from mmt-G4 (issue #91 batch 3)

Notes only. No issue was filed: the run was unattended and git- and issue-free. Build: MMT-DPI 1.10.3 (6a0afb46) in `attack-us26-b2/mmt:1.2.20`.
`dpi-lookup proto <p>` lists only the generic attributes (`p_hdr`, `p_data`, `p_payload`, counters) for snmp, tftp and ssh. `probe_attrs.sh` printed count 0 for `dns.answers` on dns-fastflux.pcap and for `ssh.p_payload` on ssh-hw-addition.pcap.
Each rule below therefore parses `udp.p_payload` or `tcp.p_payload` itself. That is a WORKAROUND, and it caps the rule at PARTIAL.

| Rule | Protocol | Needed fields | Workaround in the rule |
|---|---|---|---|
| 435 snmp_mib_walk | snmp | `snmp.version`, `snmp.community`, `snmp.pdu_type` (A0..A8), `snmp.request_id`, `snmp.varbind_count`, the first `snmp.oid` | BER walk of `udp.p_payload`: SEQUENCE, version, community, then the PDU tag |
| 437 tftp_os_image_transfer | tftp | `tftp.opcode`, `tftp.filename`, `tftp.mode`, `tftp.block` | reads the opcode, the NUL-terminated file name and the mode from `udp.p_payload` |
| 440 dns_fast_flux_answers | dns | `dns.answers` is declared but never extracted (count 0). Also wanted: per-answer `dns.answer.type`, `dns.answer.ttl`, `dns.answer.a` and `dns.qname` | parses the question and answer sections of `udp.p_payload`, with name compression |
| 441 ssh_dropbear_embedded_server | ssh | `ssh.client_banner` / `ssh.server_banner` (the RFC 4253 identification string) | compares the start of `tcp.p_payload` with `SSH-2.0-dropbear` |
