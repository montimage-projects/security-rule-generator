# Mission: Produce real SMB/NTLM forced-authentication traffic (T1187) from smbclient coerced to a rogue capture server, so the batch-2 forced-auth rules can be re-tested on real packets instead of crafted traces.
- Scope: SMB NTLM forced authentication against a rogue capture server with a fixed vs random server challenge (SMB2 and SMB1), for security-rule-generator #91 batch-2 rules (MMT 362, Snort 1091335, Suricata 1092380 SMB2 / 1092381 SMB1).
- Consumer: calling agent (issue #91 Linux-only evidence refresh).
- Protocol: SMB2 and SMB1 over TCP 445 with NTLMSSP; cleartext (no SMB encryption; SMB signing default).
- Standards: T1187 Forced Authentication. CVE none; CWE/CAPEC not checked (derived from the rules' ATT&CK id).
- Method: a rogue SMB server (impacket 0.12.0 smbserver, Responder/ntlmrelayx-style) answers the coerced client's NTLM negotiate with an NTLMSSP CHALLENGE carrying a FIXED server challenge 1122334455667788 (the legacy Responder.conf default, set explicitly here; stock impacket 0.12.0 smbserver.py sends 0xAA x8, see wan-stock-challenge) or a RANDOM one; smbclient (the coerced victim) completes the NTLM exchange. Benign is a normal session to a real Samba file server.
- Tool modes: impacket smbserver = fixed-challenge (SMB2) and fixed-challenge over SMB1, Responder-style random-challenge; smbclient = SMB3 and NT1. ntlmrelayx proper not traced: it needs relay targets; the SimpleSMBServer with a random challenge stands in for its SMB-server capture mode.
- Tool version: impacket = 0.12.0; Samba smbclient/smbd = 4.19.5 (Debian 12 / its samba package).
- Era: 2024-05..2026-05
- Traces: fixed-challenge.pcap — smbclient SMB2 -> rogue smbserver; NTLMSSP CHALLENGE serverChallenge = 1122334455667788. [MMT 362 / Snort 1091335 (SMB1 variant) / Suricata 1092380]
- Traces: fixed-challenge-smb1.pcap — smbclient SMB1 (NT1) -> rogue smbserver; fixed challenge over SMB1. [Snort 1091335 / Suricata 1092381]
- Traces: random-challenge.pcap — smbclient SMB2 -> capture server with a random challenge (contrast: not the fixed marker).
- Traces: benign.pcap — smbclient -> real Samba file server, valid labuser, normal session + file read (random challenge, no rogue marker).
- Traces: wan-stock-challenge.pcap — smbclient SMB2 from the RFC 1918 alias 10.20.0.32 -> STOCK impacket 0.12.0 smbserver.py -smb2support on the fake-WAN 192.0.2.10 (no challenge option: SimpleSMBServer's default 'A'*16 hex = serverChallenge 0xAA x8). Private -> outside. [MMT 362 / Snort 1091335 AA branch / Suricata 1092380]
- Traces: wan-fixed-challenge.pcap — as fixed-challenge, but private (10.20.0.32) -> outside (192.0.2.10). [MMT 362 / Snort 1091335 / Suricata 1092380]
- Traces: wan-fixed-challenge-smb1.pcap — as fixed-challenge-smb1 (SMB1/NT1), private -> outside. [Snort 1091335 / Suricata 1092381]
- Traces: wan-random-challenge.pcap — as random-challenge, private -> outside: the AUTHENTICATE still leaves the private network, the challenge is random.
- Traces: wan-benign.pcap — the same client (10.20.0.32) to the internal Samba file server alias 10.20.0.20: private -> private, normal session + file read.
- Generator: lab (real smbclient + real impacket smbserver / Samba smbd; the NTLM challenge on the wire is the marker).
- Server/client: victim built from server-image (Debian 12-slim @sha256:734a72b3, impacket 0.12.0 smbserver + Samba smbd); generator built from client-image (Debian 12-slim, smbclient).
- Stand-ins: 192.0.2.10 = rogue/benign SMB server; 192.0.2.32 = coerced client. RFC 5737 TEST-NET for deterministic addressing.
- Stand-ins (wan-* modes, cyberlab fake-WAN addressing): 192.0.2.10 = the rogue capture server on the outside (public-looking TEST-NET, the lab's pinned ipam address); 10.20.0.32 = the coerced client's internal RFC 1918 address and 10.20.0.20 = the internal Samba file server (wan-benign). The RFC 1918 addresses are /32 aliases the client and server add at run time (cap_add NET_ADMIN, iproute2) on the same isolated internal bridge, with /32 on-link routes; the policy allows only TEST-NET ipam subnets, so they cannot be pinned in docker-compose.yml. Provenance and the trace document therefore list the pinned 192.0.2.32 for the generator; the trace itself carries 10.20.0.32 (expect.json checks it, and checks that no TCP uses 192.0.2.32). Works on a Docker host without br_netfilter (the DGX); a host whose bridge filters off-subnet frames would drop it.
- Destination: ~/experiments/attack-us26-b2/refresh/labs/forced-auth; traces copied to the DGX traces dir and the Mac example lab/shared/forced-auth.
- Out of scope: EternalBlue/exploit; a real coercion primitive (PetitPotam/printerbug); the capture of real victim credentials (the client uses a throwaway synthetic account).

## Log
- 2026-12-06: issue #91 Linux-only evidence refresh — created lab; added fixed-challenge, fixed-challenge-smb1, random-challenge, benign.
- 2026-12-06: added wan-stock-challenge, wan-fixed-challenge, wan-fixed-challenge-smb1, wan-random-challenge, wan-benign (private -> outside addressing via run-time RFC 1918 aliases; stock impacket smbserver.py default challenge).
