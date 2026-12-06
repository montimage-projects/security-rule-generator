# Mechanism — SMB/NTLM forced authentication (T1187)

## Who is who
- **victim / server** `192.0.2.10` (smbsrv): the SMB server under test. In the attack modes it is a rogue impacket 0.12.0 smbserver (Responder/ntlmrelayx-style NTLM capture) that answers with a fixed or random NTLMSSP server challenge; in the benign mode it is a real Samba 4.19.5 smbd file server. Selected by the MODE env.
- **generator / client** `192.0.2.32`: a Linux host running smbclient as the coerced victim that NTLM-authenticates to the server. One trace per mode.
- **capture**: tcpdump in the server's network namespace, filter `host 192.0.2.32 or host 10.20.0.32`.
- **wan-* modes**: the client adds the RFC 1918 alias 10.20.0.32/32 and sends from it (private -> outside to 192.0.2.10); wan-benign's server adds the internal alias 10.20.0.20/32.

In T1187 an attacker coerces a victim to authenticate to an attacker-controlled SMB server (e.g. via a UNC path) so the attacker captures or relays the NTLM response. The detection marker here is the server side: a rogue capture server sends a FIXED NTLM challenge (1122334455667788, the legacy Responder.conf default, set explicitly in smbcap.py; stock impacket 0.12.0 smbserver.py sends 0xAA x8), unlike a real server's random challenge.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 192.0.2.32
  participant S as rogue SMB server 192.0.2.10
  C->>S: SMB2/SMB1 negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (serverChallenge = 1122334455667788)
  C->>S: NTLMSSP AUTHENTICATE (NTLM response over the fixed challenge)
```

## fixed-challenge.pcap
smbclient (SMB2/SMB3) authenticates to the rogue impacket smbserver; the NTLMSSP CHALLENGE carries serverChallenge 1122334455667788. Marker: ntlmssp.ntlmserverchallenge == 11:22:33:44:55:66:77:88.

## fixed-challenge-smb1.pcap
Same, but smbclient negotiates SMB1 (NT1) and the server answers SMB1; the fixed challenge is carried in the SMB1 NTLMSSP CHALLENGE. Marker: SMB1 dialect + the fixed challenge.

## random-challenge.pcap
smbclient (SMB2) to a capture server configured with a per-start random challenge (Responder/ntlmrelayx-style). Contrast: an NTLM challenge is present but is NOT the fixed 1122334455667788.

## benign.pcap
smbclient to the real Samba file server with a valid labuser account: a normal SMB2 session, directory listing and file read, with the server's own random challenge. No fixed-challenge marker.

## wan-stock-challenge.pcap
Roles: client = 10.20.0.32, server = 192.0.2.10

The coerced client sends from its internal RFC 1918 address 10.20.0.32 to the stock impacket 0.12.0 `smbserver.py -smb2support PUBLIC /srv/public` on the outside address 192.0.2.10 (no challenge option). `SimpleSMBServer` writes config `challenge = "A"*16`, which `processConfigFile` unhexlifies, so the wire value is serverChallenge 0xAA x8 (aa:aa:aa:aa:aa:aa:aa:aa), not the "4141414141414141" the example's comment claims.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 10.20.0.32 (internal)
  participant S as stock impacket smbserver.py 192.0.2.10 (outside)
  C->>S: SMB2 negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (serverChallenge = aa aa aa aa aa aa aa aa)
  C->>S: NTLMSSP AUTHENTICATE (private -> outside)
```

## wan-fixed-challenge.pcap
Roles: client = 10.20.0.32, server = 192.0.2.10

As fixed-challenge.pcap (SMB2, serverChallenge 1122334455667788), with the client on 10.20.0.32 and the rogue server on the outside address 192.0.2.10.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 10.20.0.32 (internal)
  participant S as rogue impacket server 192.0.2.10 (outside)
  C->>S: SMB2 negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (1122334455667788)
  C->>S: NTLMSSP AUTHENTICATE (private -> outside)
```

## wan-fixed-challenge-smb1.pcap
Roles: client = 10.20.0.32, server = 192.0.2.10

As fixed-challenge-smb1.pcap (SMB1/NT1, fixed challenge), private 10.20.0.32 -> outside 192.0.2.10.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 10.20.0.32 (internal)
  participant S as rogue impacket server 192.0.2.10 (outside)
  C->>S: SMB1 (NT1) negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (1122334455667788)
  C->>S: NTLMSSP AUTHENTICATE (private -> outside)
```

## wan-random-challenge.pcap
Roles: client = 10.20.0.32, server = 192.0.2.10

As random-challenge.pcap (random per-start challenge), private 10.20.0.32 -> outside 192.0.2.10. The NTLM AUTHENTICATE still leaves the internal network; only the challenge differs.

```mermaid
sequenceDiagram
  participant C as smbclient (coerced) 10.20.0.32 (internal)
  participant S as rogue impacket server 192.0.2.10 (outside)
  C->>S: SMB2 negotiate, session setup (NTLMSSP NEGOTIATE)
  S-->>C: NTLMSSP CHALLENGE (random per start)
  C->>S: NTLMSSP AUTHENTICATE (private -> outside)
```

## wan-benign.pcap
Roles: client = 10.20.0.32, server = 10.20.0.20

The same client (10.20.0.32) to the real Samba file server on the internal alias 10.20.0.20: a normal SMB2 session, listing and file read with Samba's random challenge. Private -> private; nothing goes to 192.0.2.10.

```mermaid
sequenceDiagram
  participant C as smbclient 10.20.0.32 (internal)
  participant F as Samba smbd 10.20.0.20 (internal file server)
  C->>F: SMB2 negotiate, session setup (NTLMSSP)
  F-->>C: NTLMSSP CHALLENGE (random)
  C->>F: AUTHENTICATE, tree connect, read readme.txt
```

## How to reproduce
Lab capture (not byte-for-byte): `cyberlab run forced-auth <mode>`. The random challenges differ per run by design; an equivalent trace passes the same expectations.

## References
- ATT&CK T1187 Forced Authentication — https://attack.mitre.org/techniques/T1187/
- impacket smbserver / ntlmrelayx — https://github.com/fortra/impacket
- MS-NLMP NTLM CHALLENGE (ServerChallenge) — https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/
