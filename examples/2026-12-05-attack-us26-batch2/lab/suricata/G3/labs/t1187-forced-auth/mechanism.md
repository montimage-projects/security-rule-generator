# Mechanism: Forced SMB authentication to an outside server

**Who is who:** the victim client is 10.0.0.15 (internal); the attacker server is 198.51.100.66 (stands for an outside host); the benign server is 10.0.0.20. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant C as 10.0.0.15 (victim client)
  participant S as 198.51.100.66 (attacker SMB server)
  C->>S: NEGOTIATE
  C->>S: SESSION_SETUP NTLMSSP_NEGOTIATE
  S-->>C: NTLMSSP_CHALLENGE
  C->>S: SESSION_SETUP NTLMSSP_AUTH (user, domain, NTLMv2 response)
```

The attacker makes a victim open a UNC path on a server it controls. Windows then logs on with NTLM and sends its NTLMv2 response, which the attacker extracts from the capture and cracks. Internal clients log on to internal file servers all the time; an NTLMSSP_AUTH sent over SMB to an address outside the organisation is the network trace of this forced logon (rule 1092380, HOME_NET to !HOME_NET).

## attack-smb2.pcap
Roles: victim = 10.0.0.15, attacker = 198.51.100.66

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant S as 198.51.100.66
  C->>S: SMB2 negotiate, session setup x2 (NTLMSSP), tree connect
```

Rule 1092380 fires. Synthetic (crafted).

## attack-smb1.pcap
Roles: victim = 10.0.0.15, attacker = 198.51.100.66

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant S as 198.51.100.66
  C->>S: SMB1 negotiate, SessionSetupAndX x2 (NTLMSSP), TreeConnectAndX
```

Rule 1092380 fires. Synthetic (crafted).

## benign-smb2.pcap
Roles: client = 10.0.0.15, server = 10.0.0.20

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant S as 10.0.0.20
  C->>S: SMB2 NTLM logon to an internal file server
```

Rule 1092380 stays silent. Synthetic (crafted).

## benign-smb1.pcap
Roles: client = 10.0.0.15, server = 10.0.0.20

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant S as 10.0.0.20
  C->>S: SMB1 NTLM logon to an internal file server
```

Rule 1092380 stays silent. Synthetic (crafted).

## References
- [T1187](https://attack.mitre.org/techniques/T1187/) — Forced Authentication
- [NTLMssp-Extract](https://github.com/sinnaj-r/NTLMssp-Extract) — extracts NetNTLMv2 from captured NTLMSSP type 2/3
- [ET INFO Outbound SMB NTLM Auth Attempt to External Address (2044665)](https://rules.evebox.org/pub/et/open/2044665) — same detection idea
