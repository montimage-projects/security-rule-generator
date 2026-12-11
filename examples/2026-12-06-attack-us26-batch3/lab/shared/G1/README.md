# attack-us26 batch 3 — Group G1 lab evidence (Active Directory / SMB / DCERPC / HTTP C2)

Real / reimplemented protocol traffic for issue #91 batch-3 group **G1**, built as isolated
`cyberlab` labs on the DGX so Snort 3 / Suricata 7 / MMT-Security rule writers can test detection
rules for five ATT&CK techniques. **Defensive detection-rule testing only**: the realm, accounts and
passwords are synthetic throwaway values on internal, egress-free Docker bridges; no exploit code, no
shellcode, no real credentials; transferred files and web content are inert stubs.

- **Where built:** DGX (arm64, Ubuntu 24.04, Docker 29.2.1), cyberlab v1.8.0. TShark 4.2.5
  (`cyberlab/tools:local`) confirmed every marker below.
- **Source traces on the DGX:** `~/experiments/attack-us26-b3/traces/<lab>/<mode>.pcap` (+ per-mode
  `<mode>.provenance.json`, a shared lab `verify.json`, and `profiles/`); labs at
  `~/experiments/attack-us26-b3/labs/G1/<lab>`. Manifest: `traces/G1-MANIFEST.tsv`.
- **Capture profiles:** every trace passed the `rule-test` set (`checksum-bad`, `pcapng`) under
  `out/profiles/` (copied to `traces/<lab>/profiles/` on the DGX).
- **Addressing:** each lab uses the TEST-NET /27 **203.0.113.96/27** (re-addressed from batch 2).
- **provenance / verify naming:** cyberlab writes `out/<mode>.provenance.json` per trace and one
  lab-level `out/verify.json`; both are copied next to the pcaps in `traces/<lab>/`.

## Versions / images (digest-pinned)

| Component | Version | Image |
|---|---|---|
| Samba AD DC (realm LAB.TEST) | 4.19.5 (Ubuntu 24.04 samba) | `ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391` |
| impacket client + smbclient/ldap-utils | impacket 0.12.0 (pip, 2024-05); Debian 12 | `debian:12-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc` |
| Caldera-stub C2 + Sandcat-stub agent | Python 3.11 stdlib (reimpl of mitre/sandcat @ 1a68819) | `debian:12-slim@sha256:734a72b3…` |
| capture / tshark | tcpdump 4.99.4 / TShark 4.2.5 | `cyberlab/tools:local` |

Each trace is < 1 MB (largest 40 KB). **real** = produced by real open-source protocol tools;
**reimplementation** = Windows-only / C2-framework tool (mimikatz, PowerShell, Caldera) whose
documented wire markers are reproduced from public source; **crafted** = none used.

---

## Lab: samba-ad — real Samba 4.19.5 AD DC (LAB.TEST) vs an impacket 0.12.0 client

DC 203.0.113.100 (dc.lab.test), client 203.0.113.110, capture on the DC netns. The DC answers or
refuses; **the client request on the wire is the detection marker**. Frame numbers are from the stated
`<mode>.pcap`.

### smb-collection.pcap — T1039 Data from Network Shared Drive (real; attack)
smbclient maps //dc/data (net-use equivalent), lists it, then (recurse ON; mget *) pulls every inert
decoy. Markers: SMB2 TREE_CONNECT to \\dc\data (`smb2.cmd==3`, 8 frames); SMB2 CREATE of passwords.txt
(f81), clients.csv (f89), finance-2026.xlsx (f97), reports\report.docx (f113), reports\q4-notes.txt
(f121); SMB2 READ of content (`smb2.cmd==8`, 10 frames). 137 frames.

### smb-collection-benign.pcap — benign SMB (real; benign)
Single get report.docx from the same share (one normal file copy). TREE_CONNECT + one CREATE/READ, no
bulk sweep. 45 frames.

### winreg-modify.pcap — T1112 Modify Registry / MS-RRP (real; attack)
impacket reg add (real tool) then impacket rrp forces the write requests the Samba DC refuses. Markers:
WINREG bind `dcerpc.cn_bind_to_uuid==338cd001-2244-31f1-aaaa-900038001003`; BaseRegCreateKey
`winreg.opnum==6` (f112, f116); **BaseRegSetValue `winreg.opnum==22` (f118, f122)**. 126 frames.

### winreg-query.pcap — benign remote registry read (real; benign)
impacket reg query: WINREG bind + OpenLocalMachine (`winreg.opnum==2`) + BaseRegOpenKey (15) +
EnumKey/EnumValue (9/10). **No `winreg.opnum==22`.** 192 frames.

### dcshadow.pcap — T1207 Rogue Domain Controller / DCShadow (reimplementation; attack)
mimikatz lsadump::dcshadow is Windows-only; its wire markers are reproduced. Markers: LDAP ADD of a
rogue nTDSDSA/server object in the Configuration NC (`frame contains "nTDSDSA"`, f29, f30); DRSUAPI
bind `dcerpc.cn_bind_to_uuid==e3514235-4b06-11d1-ab04-00c04fc2dcd2` (f50); **IDL_DRSReplicaAdd
`drsuapi.opnum==5` (f56)** (sent directly — impacket 0.12.0 has no DRSReplicaAdd stub). Samba refuses
both; the requests are the markers. Upstream: gentilkiwi/mimikatz modules/kuhl_m_lsadump_dc.c; MS-DRSR
opnum 5. 76 frames.

### gpo-discovery.pcap — T1615 Group Policy Discovery (reimplementation; attack)
PowerShell Get-GPO/gpresult is Windows-only; its wire behaviour is reproduced with real tools. Markers:
LDAP searchRequest (objectClass=groupPolicyContainer) (`frame contains "groupPolicyContainer"`, f27)
returning gPCFileSysPath; SMB2 read of
\\dc\sysvol\lab.test\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\GPT.INI (f70, f73). The wire
resembles legitimate Group-Policy processing — writers decide whether to rule on it. 82 frames.

### benign.pcap — normal domain activity (real; benign)
Kerberos logon, smbclient sysvol list + file write/read, LDAP labuser lookup, samba-tool query. No
WINREG / DRSUAPI opnum-5 / groupPolicyContainer markers. 159 frames.

(The lab retains the batch-2 DRSUAPI helper scripts drsuapi_getncchanges.py / drsuapi_nopriv.py,
unused by the G1 modes.)

---

## Lab: caldera-http — Caldera Sandcat HTTP C2 reimplementation

C2-stub server 203.0.113.102:8888, Sandcat-stub agent 203.0.113.112. **Reimplementation** (Caldera
server is a Windows/Python app and the ability targets Windows net.exe): only the documented HTTP
contract is reproduced. Upstream: mitre/sandcat gocat/contact/api.go @
1a688193ede137bb62d99084823fefd06d7f3e7d (API_BEACON = "/beacon", POST body base64.StdEncoding(JSON))
and gocat/sandcat.go (default group red, c2 HTTP, the User-Agent below).

### caldera-beacon.pcap — T1087.002 Account Discovery: Domain Account over HTTP (reimplementation; attack)
The agent POSTs base64(JSON) profiles to **/beacon** (f18, f32, f46, f60, f74) with Caldera's default
Sandcat User-Agent **Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)
Chrome/60.0.3112.113 Safari/537.36**, is tasked "net user /domain" (base64 inside the base64(JSON)
tasking), and returns an **inert canned** domain-account list. Markers:
`http.request.method=="POST" and http.request.uri=="/beacon"`; the default UA; the base64(JSON) profile
body (decodes to paw/platform/executors/group:"red"). 82 frames.

### http-browse.pcap — benign HTTP browsing (real; benign)
Normal GET / (f15), /index.html (f27), /favicon.ico (f39), / (f49) with a Firefox UA. No /beacon, no
Caldera UA, no base64 profile. 57 frames.

---

## Not produced / caveats
- No live mimikatz/PowerShell/Caldera: T1207, T1615 and T1087.002 are reimplementations reproducing
  public wire markers; the opnum-5 (DCShadow) and SetValue (T1112) requests are client requests the
  Samba DC **refuses** — detection keys on the request, not a server success.
- T1615 and SMB-collection wire overlap with legitimate admin activity; benign counterparts
  (smb-collection-benign, and benign.pcap's normal LDAP/SMB for GPO) are provided for false-positive
  gauging.
- T1087.002 account discovery rides inside the Caldera C2 channel; "net user /domain" is base64-in-
  base64, so the stable cleartext markers are the /beacon URI and the default Sandcat User-Agent.
