# Mechanism: PsExec service execution (MS-SCMR RCreateServiceW)

**Who is who:** the attacker is 10.0.0.15 running PsExec; the victim is 10.0.0.20, the remote Windows host. Crafted traces (synthetic, `gen.py`, standard library only): fixed addresses, named in each trace's Roles line.

```mermaid
sequenceDiagram
  participant A as 10.0.0.15 (PsExec)
  participant V as 10.0.0.20 (target)
  A->>V: tree ADMIN$, CREATE+WRITE PSEXESVC.exe
  A->>V: tree IPC$, svcctl bind
  A->>V: ROpenSCManagerW, RCreateServiceW(PSEXESVC), RStartServiceW
  A->>V: CREATE pipes PSEXESVC, PSEXESVC-WS01-4242-stdin/stdout/stderr
```

PsExec copies its service binary to ADMIN$, creates and starts a service through the Service Control Manager RPC interface (MS-SCMR on \PIPE\svcctl), then talks to the service over named pipes whose names start with PSEXESVC. A detector keys on RCreateServiceW over svcctl (any remote service creation, rule 1092350) and on the PSEXESVC name in SMB file and pipe opens (the default PsExec artefact, rule 1092351).

## attack.pcap
Roles: attacker = 10.0.0.15, victim = 10.0.0.20

```mermaid
sequenceDiagram
  participant A as 10.0.0.15
  participant V as 10.0.0.20
  A->>V: PSEXESVC.exe copy, svcctl 15, 12, 19, 0, PSEXESVC pipes
```

Rules 1092350 and 1092351 fire. Synthetic (crafted).

## benign.pcap
Roles: client = 10.0.0.15, server = 10.0.0.20

```mermaid
sequenceDiagram
  participant C as 10.0.0.15
  participant V as 10.0.0.20
  C->>V: read docs share file, svcctl 15, 16, 6, 0
```

A service query without creation: both rules stay silent. Synthetic (crafted).

## References
- [T1569.002](https://attack.mitre.org/techniques/T1569/002/) — Service Execution
- [T1021.002](https://attack.mitre.org/techniques/T1021/002/) — SMB/Windows Admin Shares
- [Stamus Networks lateral movement ruleset](https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz) — svcctl UUID, RCreateServiceW opnum 12
- [Hack The Box: detecting PsExec](https://hackthebox.com/blog/how-to-detect-psexec-and-lateral-movements) — PSEXESVC service, binary path and pipes
