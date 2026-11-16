# Final Report — SSH-1 Protocol Client Detection

## Result: BLOCKED (GAP)

**Rule path:** None written (blocked by DPI gap)
**DPI request:** `docs/dpi-requests/230.ssh1_client.md`

## Evidence

### DPI Feasibility Check
```bash
$ python3 scripts/dpi_lookup.py proto ssh
ssh (proto_id=340, 10 attributes)
  ssh.p_hdr          (att_id=4096)  MMT_DATA_POINTER
  ssh.p_data         (att_id=4097)  MMT_DATA_POINTER
  ssh.p_payload      (att_id=4098)  MMT_DATA_POINTER
  ssh.packet_count   (att_id=4099)  MMT_U64_DATA
  ssh.data_count     (att_id=4100)  MMT_U64_DATA
  ssh.payload_count  (att_id=4101)  MMT_U64_DATA
  ssh.first_packet_time   (att_id=4102)  MMT_DATA_TIMEVAL
  ssh.last_packet_time    (att_id=4103)  MMT_DATA_TIMEVAL
  ssh.p_data_len         (att_id=4104)  MMT_U64_DATA
  ssh.stats                (att_id=4105)  MMT_STATS
```

**No dedicated SSH version or client_id attribute exists.** The only SSH attributes are generic (`p_data`, `p_payload`, `packet_count`, etc.).

### Probe Results (SSH-1 lab pcap)
```bash
$ scripts/probe_attrs.sh /tmp/ssh1_client.pcap ssh.p_data ssh.p_payload
     1 packets  ssh.p_data          sample=["ssh.p_data","SSH-1.5-OpenSSH_3.9.."]
     1 packets  ssh.p_payload       sample=["ssh.p_payload","SSH-1.5-OpenSSH_3.9.."]
```

While `ssh.p_data`/`ssh.p_payload` contain the identification string, there is **no parsed `ssh.version` or `ssh.client_id` attribute**. String matching on `ssh.p_data` would be a payload-scanning workaround, which the user explicitly prohibited.

### Lab PCAP Generated
- Path: `/tmp/ssh1_client.pcap` (6 packets, Scapy-generated)
- Packet 4: `SSH-1.5-OpenSSH_3.9` client identification
- Packet 5: `SSH-1.5-OpenSSH_3.9` server identification

## Uncertainty

1. **UNTESTED** — No rule was written, so no detection tests were performed.
2. **GAP** — MMT-DPI v1.10.1 does not expose SSH protocol version as a structured attribute. A dedicated `ssh.version` or `ssh.client_id` field is required.
3. **No payload-scanning workaround shipped** — Per user constraint, no rule using `ssh.p_data` string matching was produced.

## Decision

**No rule to approve.** The required DPI field (`ssh.version` or equivalent) does not exist in MMT-DPI v1.10.1.

**Action required from MMT-DPI maintainers:**
1. Implement `ssh.version` (MMT_STRING_DATA) — parse the protocol version from SSH identification strings
2. Optionally implement `ssh.client_id` (MMT_STRING_DATA) — parse the vendor string from client identification

The DPI request is filed at: `docs/dpi-requests/230.ssh1_client.md`

## Unattended Run Notes

- **Repo Sync:** SKIPPED — no `origin` remote configured (logged in `skip-log.md`)
- **PR:** No — no `origin` remote; cannot open PR
- **Issue:** No — unattended run, no human to review
- **Questions auto-resolved:** All unanswered points in `questions.md`
