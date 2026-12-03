# Mechanism: Metasploit Meterpreter stage transfer (reverse_tcp)

**Who is who:** the `victim` service plays the attacker's Metasploit multi/handler (it listens on 4444-4447 and sends the stage); the `generator` service plays the compromised host's stager (it connects out and reads the stage, never executing it). Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant H as Compromised host (stager emulator)
  participant M as Attacker (Metasploit multi/handler)
  H->>M: TCP connect to 4444
  M-->>H: 4-byte stage length
  M-->>H: Meterpreter stage (metsrv DLL with MZ bootstrap)
  Note over H: a real stager jumps into the stage, the emulator stops here
```

A user runs a small Metasploit stager (a downloaded file, an infected disk). The stager connects back to the attacker's handler, reads a length and then the much larger Meterpreter stage and runs it in memory. For windows/meterpreter/reverse_tcp the stage is the metsrv DLL whose DOS header is overwritten with a bootstrap that starts with "MZ" (dec ebp; pop edx) and calls the ReflectiveLoader; for python it is base64 of zlib-compressed Python; for osx x64 a small intermediate stage then a Mach-O image. A detector looks at what the handler sends first on a connection that carries no application protocol.

## attack.pcap

```mermaid
sequenceDiagram
  participant H as Stager emulator
  participant M as multi/handler 4444
  H->>M: SYN, connect
  M-->>H: length (4 bytes LE) + MZ E8 00 00 00 00 5B 52 45 55 89 E5 ...
```

## attack-x64.pcap

```mermaid
sequenceDiagram
  participant H as Stager emulator
  participant M as multi/handler 4447
  H->>M: SYN, connect
  M-->>H: length (4 bytes LE) + MZ 41 52 55 48 89 E5 48 83 EC 20 ...
```

## attack-python.pcap

```mermaid
sequenceDiagram
  participant H as Stager emulator
  participant M as multi/handler 4445
  M-->>H: length (4 bytes BE) + base64(zlib(meterpreter.py))
```

## attack-osx.pcap

```mermaid
sequenceDiagram
  participant H as Stager emulator
  participant M as multi/handler 4446
  M-->>H: intermediate stage + Mach-O (CF FA ED FE)
```

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client
  participant S as Benign file service
  S-->>C: 4444: length + benign PE (t32.exe)
  S-->>C: 4445: length + base64(zlib(benign Python))
  C->>S: GET /w32.exe on 8080
```

## References
- [Metasploit stager.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/stager.rb) - handle_connection: stage sent over the connection
- [Metasploit meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/meterpreter_loader.rb) - MZ bootstrap patched into the DOS header
- [Metasploit meterpreter_loader_x64.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/windows/x64/meterpreter_loader_x64.rb) - x64 MZ bootstrap (pop r10)
- [Metasploit osx x64 meterpreter stage](https://github.com/rapid7/metasploit-framework/blob/master/modules/payloads/stages/osx/x64/meterpreter.rb) - mid-stager (mmap, recvfrom) then the Mach-O
- [Metasploit python reverse_tcp.rb](https://github.com/rapid7/metasploit-framework/blob/master/lib/msf/core/payload/python/reverse_tcp.rb) - big-endian length, exec(zlib.decompress(base64.b64decode(d)))
- [MITRE ATT&CK T1105](https://attack.mitre.org/techniques/T1105/) - Ingress Tool Transfer
- [MITRE ATT&CK T1571](https://attack.mitre.org/techniques/T1571/) - Non-Standard Port
- [MITRE ATT&CK T1204.002](https://attack.mitre.org/techniques/T1204/002/) - User Execution: Malicious File
