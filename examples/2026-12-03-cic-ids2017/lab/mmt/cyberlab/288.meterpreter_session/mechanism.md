# Mechanism: Metasploit staged reverse_tcp: Meterpreter stage transfer, TLV session, Windows command shell

**Who is who:** the compromised host is the `generator` service (host_emu.py: it behaves on the wire like the Metasploit stager, reads what it is sent and executes nothing); the attacker's handler is the `victim` service (real msfconsole 6.5.13 multi/handler, or the Metasploit 4.15 emulator msf4_emu.py, or the benign file server). The compromised host opens the connection, so roles are reversed against the usual client/server picture. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant H as Compromised host (generator, stager emulator)
  participant M as Attacker handler (victim, msfconsole)
  H->>M: TCP connect (reverse_tcp)
  M-->>H: 4-byte stage length (little-endian: Windows, big-endian: Python)
  M-->>H: stage: metsrv DLL with MZ bootstrap / Python Meterpreter
  Note over H: a real victim runs the stage, the emulator only reads it
  M-->>H: XOR-obfuscated TLV requests (core_machine_id, core_loadlib stdapi, ...)
  H-->>M: TLV answers (attack-msf4 only)
```

A staged payload is a small stager that connects back and runs whatever the handler sends. For Windows the handler sends the stage length, then the metsrv DLL whose DOS header is overwritten with a bootstrap that calls the DLL's reflective loader (x86: MZ = dec ebp; pop edx; then call $+5; x64: MZ = pop r10; push r10; push rbp; mov rbp,rsp). For Python it sends a big-endian length and the Python Meterpreter (raw source in Metasploit 4.x, base64 zlib in 6.x) which the stager passes to exec(). Then both sides exchange TLV packets, each prefixed by a random XOR key that scrambles the rest.

What a detector keys on: the bootstrap bytes at the start of the stage (a real executable continues MZ with 90 00), the length-then-code framing of the Python stage, and the fixed structure of de-XORed TLV headers (packet type, length, TLV meta types). A cmd.exe shell over TCP starts with its version banner.

## attack.pcap

```mermaid
sequenceDiagram
  participant H as Compromised host (generator)
  participant M as msfconsole 6.5.13 (victim)
  H->>M: connect :443 (windows/meterpreter/reverse_tcp)
  M-->>H: length, 207 KB stage 4D 5A E8 00 00 00 00 5B 52 45 55 89 E5 ...
  M-->>H: XOR TLV request (387 bytes)
  H->>M: connect :4444 (windows/x64/meterpreter/reverse_tcp)
  M-->>H: length, 262 KB stage 4D 5A 41 52 55 48 89 E5 ...
  M-->>H: XOR TLV request
  H->>M: connect :8001 (python/meterpreter/reverse_tcp)
  M-->>H: big-endian length, 34 KB stage "eNrs..." (base64 zlib), XOR TLV request
```

Rules 288 (twice), 289 and 290 (once per connection) fire. The host never answers the requests, so the handler drops each session after a timeout.

## attack-msf4.pcap

```mermaid
sequenceDiagram
  participant H as Compromised host (generator)
  participant E as Metasploit 4.15 emulator (victim)
  H->>E: connect :443
  E-->>H: [len].pack('V'), stage MZ + 4.15 x86 bootstrap + config
  loop 6 requests
    E-->>H: XOR key (N) + TLV request (key bytes reversed, as packet.rb to_r)
    H-->>E: XOR key + TLV response
  end
  H->>E: connect :8001
  E-->>H: [len].pack('N'), raw meterpreter.py, 6 requests and answers
```

The 2017 wire format, emulated from the 4.15.0 source with this image's DLLs and meterpreter.py (newer than 2017). Rules 288, 289 and 290 fire.

## attack-shell.pcap

```mermaid
sequenceDiagram
  participant H as Compromised host (generator)
  participant M as msfconsole shell_reverse_tcp handler (victim)
  H->>M: connect :4445
  H->>M: "Microsoft Windows [Version 6.0.6002] ... C:\Users\victim\Downloads>"
```

Rule 291 fires.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as File server (victim)
  loop t32.exe, t64.exe, an ELF, decoder.py
    C->>S: :4444 byte order, 4-byte length, file
    S-->>C: 4-byte length, the same file (MZ 90 00 ... for the executables)
  end
  C->>S: HTTP GET each file on :8080
  S-->>C: telnet :23 banner, then "Microsoft Windows [Version ...]" from port 23
```

The same length-then-data framing with real executables and Python source, HTTP downloads, and the only legitimate sender of the cmd.exe banner (a telnet server on port 23). Rules 288-291 stay silent.

## References
- [T1204.002 User Execution: Malicious File](https://attack.mitre.org/techniques/T1204/002/) — the victim runs the payload
- [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) — the stage transfer
- [T1095 Non-Application Layer Protocol](https://attack.mitre.org/techniques/T1095/) — Meterpreter TLV over raw TCP
- [T1571 Non-Standard Port](https://attack.mitre.org/techniques/T1571/) — handler ports
- [T1059.003 Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/), [T1059.006 Python](https://attack.mitre.org/techniques/T1059/006/)
- [stager.rb 4.15.0](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/stager.rb), [windows.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows.rb), [meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/meterpreter_loader.rb), [x64 meterpreter_loader.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/windows/x64/meterpreter_loader.rb), [python/reverse_tcp.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/msf/core/payload/python/reverse_tcp.rb), [packet.rb](https://github.com/rapid7/metasploit-framework/blob/4.15.0/lib/rex/post/meterpreter/packet.rb)
