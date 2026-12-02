# Mechanism: LOIC TCP flood (T1498.001)

**Who is who:** the attacker is the lab's `generator` service, running loic_emu.py, a source-faithful emulator of LOIC's flooder threads; the victim is the `victim` service, nginx 1.27 on TCP 80, answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC emulator)
  participant V as Victim (nginx)
  loop 10 threads, one connection each
    A->>V: SYN, handshake
    loop until the server closes, for 1.5 s
      A->>V: "U dun goofed", one small segment
      Note over A: sleep Delay+1 ms
    end
    Note over A,V: nginx would answer 400 and close after its header buffer fills, and the thread would reconnect, but 1.5 s of junk (about 2.8 KB per connection) stays under that, so this trace holds 10 connections
  end
```

LOIC's TCP mode opens one connection per thread and writes the message box text (default "U dun goofed", optionally with 6 random capital letters) into it in a tight loop with Nagle off, so every write is one small segment; when the server closes, the thread opens a new connection. What a detector keys on: a stream of tiny client segments on one connection with almost no data coming back (rule 277: 200 segments of at most 128 bytes per second per client, server and port, with replies under 1 in 20), and the default message itself (rule 278). The lab emulates the C# loop in Python; the speed slider is set to 5 so 1.5 s of traffic fits under 1 MB.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 10 threads, one connection each
    A->>V: SYN, handshake
    loop until the server closes, for 1.5 s
      A->>V: "U dun goofed", one small segment
      Note over A: sleep Delay+1 ms
    end
    Note over A,V: nginx would answer 400 and close after its header buffer fills, and the thread would reconnect, but 1.5 s of junk (about 2.8 KB per connection) stays under that, so this trace holds 10 connections
  end
```

Real capture of the emulator against a real server.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator, browser-like)
  participant S as Server (nginx)
  loop 6 page loads, 0.8 s apart
    C->>S: GET page, then 30 assets over 6 keep-alive connections
  end
  C->>S: POST 300 KB upload in large segments
```

Expected verdicts: rules 277 and 278 stay silent. Page loads send requests of a few hundred bytes and get as much back; the upload uses large segments. Real capture.

## References
- [LOIC XXPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/XXPFlooder.cs) — the per-thread TCP/UDP loop
- [LOIC frmMain.Designer.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/frmMain.Designer.cs) — defaults: message "U dun goofed", 10 threads
- [MITRE ATT&CK T1498.001 Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the technique
- [CAPEC-125 Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern
- [CAPEC-482 TCP Flood](https://capec.mitre.org/data/definitions/482.html) — TCP flood pattern
- [CAPEC-469 HTTP DoS](https://capec.mitre.org/data/definitions/469.html) — HTTP flood pattern
