# Mechanism: PsExec-style remote service creation over SMB2 (crafted) and benign service listing

**Who is who:** client = 10.26.3.33 (operator host running PsExec); server = 10.26.3.41 (target Windows host). Crafted traces: addresses are fixed by the generator.

PsExec copies PSEXESVC.exe to ADMIN$, creates and starts service PSEXESVC through svcctl, then opens its \\PSEXESVC and -stdin/-stdout/-stderr pipes (impacket psexec.py/serviceinstall.py follow the same pattern with RemCom); the copied binary is an inert 512-byte placeholder ("MZ" + zeros).

## attack.pcap
Roles: client = 10.26.3.33, server = 10.26.3.41

Crafted (synthetic) by `python3 gen_psexec.py attack` with wire.py frame builders: PSEXESVC.exe copy to ADMIN$, svcctl OpenSCManagerW, CreateServiceW (PSEXESVC), StartServiceW, PSEXESVC pipes.

## attack-renamed.pcap
Roles: client = 10.26.3.33, server = 10.26.3.41

Crafted (synthetic) by `python3 gen_psexec.py attack-renamed` with wire.py frame builders: the same with PsExec -r WinUpdSvc (no PSEXESVC string).

## attack-sealed.pcap
Roles: client = 10.26.3.33, server = 10.26.3.41

Crafted (synthetic) by `python3 gen_psexec.py attack-sealed` with wire.py frame builders: the attack trace with svcctl at RPC packet privacy (auth level 6) placeholder verifiers.

## benign.pcap
Roles: client = 10.26.3.33, server = 10.26.3.41

Crafted (synthetic) by `python3 gen_psexec.py benign` with wire.py frame builders: svcctl OpenSCManagerW, EnumServicesStatusW, OpenServiceW, QueryServiceStatus, CloseServiceHandle, then a document copy to C$.
