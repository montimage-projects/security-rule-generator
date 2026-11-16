# Research — SSH-1 Protocol Client Detection

## Attack Description
SSH-1 is an obsolete, insecure version of the SSH protocol. Modern SSH implementations only support SSH-2. Clients that still attempt SSH-1 connections represent a security risk (weak cryptography, vulnerable to MITM attacks).

## Network-Observable Indicators

| # | Indicator | Protocol/Field | Value/Pattern | Source |
|---|-----------|---------------|---------------|--------|
| 1 | SSH client identification string | SSH handshake (client → server) | Starts with `SSH-1.` | RFC 4253 Section 4.2; protocol spec |
| 2 | SSH protocol version | SSH client identification | `SSH-1.x-...` | Wireshark SSH dissector |

## Attack Variant
- SSH-1.0 identification string: `SSH-1.5-...`
- SSH-1.1 identification string: `SSH-1.5-...` or `SSH-1.1-...`
- All start with `SSH-1.` prefix

## Evidence Plan
- **Repo pcap:** `check/pcap/2.ssh.pcap` — contains SSH-2.0 only (OpenSSH 7.2 client → OpenSSH 6.6 server)
- **SSH-1 evidence pcap:** None available in repo or public sources found
- **Lab generation:** Would require an SSH-1 client (e.g., old PuTTY version or custom Scapy script)
- **Verdict:** Evidence pcap NOT available → detection UNTESTED

## Benign Traffic
- `check/pcap/2.ssh.pcap` — SSH-2.0 traffic, suitable for false-positive check

## DPI Feasibility Assessment

### Available SSH DPI Attributes (MMT-DPI v1.10.1)
```
ssh.p_hdr          (att_id=4096)  MMT_DATA_POINTER
ssh.p_data         (att_id=4097)  MMT_DATA_POINTER  ← sample: "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.."
ssh.p_payload      (att_id=4098)  MMT_DATA_POINTER  ← sample: "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.."
ssh.packet_count   (att_id=4099)  MMT_U64_DATA
ssh.data_count     (att_id=4100)  MMT_U64_DATA
ssh.payload_count  (att_id=4101)  MMT_U64_DATA
ssh.p_data_len     (att_id=4104)  MMT_U64_DATA
```

### Probe Results (check/pcap/2.ssh.pcap)
- `ssh.p_hdr` — count 0 (never extracted from this pcap)
- `ssh.p_data` — OK, sample: `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2..`
- `ssh.p_payload` — OK, sample: `SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2..`

### Gap Analysis
**No dedicated SSH version or client_id DPI field exists.** The SSH protocol dissection in MMT-DPI v1.10.1 does not expose:
- `ssh.version` — would contain the negotiated protocol version (1 vs 2)
- `ssh.client_id` — would contain the parsed client identification string
- `ssh.client_version` — would contain just the version number

The only way to detect SSH-1 is via string matching on `ssh.p_data` or `ssh.p_payload` — which is a **payload-scanning workaround**, not a native DPI field.

### Verdict: GAP
Per the user's constraint: "Treat a missing DPI field as a gap: do not ship a payload-scanning workaround."

**No rule can be shipped.** The required DPI field (`ssh.version` or equivalent) does not exist in MMT-DPI v1.10.1.
