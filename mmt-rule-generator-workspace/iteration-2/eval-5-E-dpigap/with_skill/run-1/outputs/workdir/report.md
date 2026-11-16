# Final Report: SSH-1 Protocol Detection Rule

## Result
BLOCKED — DPI gap: MMT-DPI does not extract SSH protocol version or client identification string as a structured attribute. User explicitly prohibited payload-scanning workaround.

## Evidence

### DPI Lookup
```
$ python3 skills/mmt-rule-generator/scripts/dpi_lookup.py check ssh.protocol_version
MISSING-ATT    ssh.protocol_version                     protocol ssh (id 340) has no 'protocol_version'; similar: none
--
0/1 found
```

### SSH DPI Attributes (proto_id=340)
```
ssh.p_hdr                               att_id=4096  MMT_DATA_POINTER
ssh.p_data                              att_id=4097  MMT_DATA_POINTER
ssh.p_payload                           att_id=4098  MMT_DATA_POINTER
ssh.packet_count                        att_id=4099  MMT_U64_DATA
ssh.data_count                          att_id=4100  MMT_U64_DATA
ssh.payload_count                       att_id=4101  MMT_U64_DATA
ssh.first_packet_time                   att_id=4102  MMT_DATA_TIMEVAL
ssh.last_packet_time                    att_id=4103  MMT_DATA_TIMEVAL
ssh.p_data_len                          att_id=4104  MMT_U64_DATA
ssh.stats                               att_id=4105  MMT_STATS
```

No string or version attribute exists for SSH.

### Existing SSH Rules
- `rules/1.ssh.xml` — SSH brute force detection (SYN-based, no protocol version)
- `check/pcap/2.ssh.pcap` — SSH-2 traffic only (benign for this detection)

## DPI Gap Document
- File: `docs/dpi-requests/ssh1_detect.ssh1_protocol.md`
- GitHub Issue: https://github.com/montimage-projects/mmt-dpi/issues/768

## Uncertainty
- **UNTESTED**: No attack pcap with SSH-1 traffic exists in the repository
- **ASSUMED**: SSH-1 identification strings are always on TCP port 22
- **ASSUMED**: "SSH-1." prefix is unique to SSH-1 (not a false positive for SSH-2)

## Assumptions (unattended run)
- PR authorization: ASSUMED yes
- DPI gap issue filing: ASSUMED yes
- Repo sync: SKIPPED (no `origin` remote)

## Decision
The rule cannot be written without violating the user's constraint to not ship a payload-scanning workaround. The detection requires an MMT-DPI attribute that extracts the SSH client identification string or protocol version. Until that attribute is added to MMT-DPI, this rule remains BLOCKED.

## Next Steps
1. Wait for mmt-dpi issue #768 to be addressed (add `ssh.protocol_version` or `ssh.client_identification` attribute)
2. Regenerate DPI header with `make gen_dpi`
3. Re-run this skill to write the rule using the new attribute

## Files Produced
- `$WORK/brief.md` — Attack brief
- `$WORK/research.md` — Research notes
- `$WORK/questions.md` — Questions and assumptions
- `docs/dpi-requests/ssh1_detect.ssh1_protocol.md` — DPI gap request document
- GitHub Issue: https://github.com/montimage-projects/mmt-dpi/issues/768
