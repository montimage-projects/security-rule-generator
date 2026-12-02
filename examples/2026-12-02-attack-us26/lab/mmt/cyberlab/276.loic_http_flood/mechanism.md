# Mechanism: LOIC HTTP flood (T1498.001)

**Who is who:** the attacker is the lab's `generator` service, running loic_emu.py, a source-faithful emulator of LOIC's flooder threads; the victim is the `victim` service, nginx 1.27 on TCP 80, answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator, LOIC emulator)
  participant V as Victim (nginx)
  loop 10 threads, for 1.5 s
    A->>V: SYN, handshake
    A->>V: GET / with Host, Firefox 36-46 User-Agent, Accept */* only
    A->>V: FIN, no wait for the reply
    Note over A: sleep Delay+1 ms, then a new connection
  end
```

LOIC's HTTP mode runs one loop per thread: open a new TCP connection, send one GET built by Functions.RandomHttpHeader (only Host, User-Agent and Accept headers), close the socket without waiting for the reply when "Wait for reply" is off, sleep Delay+1 ms, repeat. Ten threads by default. What a detector keys on: one client sending far more HTTP requests per second to one server port than a browser does, each on a fresh connection. Rule 276 counts request segments per source, server and port per second (100). The lab emulates the C# loop in Python with the same headers and pacing knobs; the speed slider is set to 20 so 1.5 s of traffic fits under 1 MB.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (nginx)
  loop 10 threads, for 1.5 s
    A->>V: SYN, handshake
    A->>V: GET / with Host, Firefox 36-46 User-Agent, Accept */* only
    A->>V: FIN, no wait for the reply
    Note over A: sleep Delay+1 ms, then a new connection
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

Expected verdict: rule 276 stays silent, since a page load sends 31 requests in about a tenth of a second and the busiest second stays under 100. Real capture.

## References
- [LOIC HTTPFlooder.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/HTTPFlooder.cs) — the per-thread HTTP loop
- [LOIC Functions.cs](https://github.com/NewEraCracker/LOIC/blob/master/src/Functions.cs) — RandomHttpHeader and RandomUserAgent
- [MITRE ATT&CK T1498.001 Direct Network Flood](https://attack.mitre.org/techniques/T1498/001/) — the technique
- [CAPEC-125 Flooding](https://capec.mitre.org/data/definitions/125.html) — the attack pattern
- [CAPEC-482 TCP Flood](https://capec.mitre.org/data/definitions/482.html) — TCP flood pattern
- [CAPEC-469 HTTP DoS](https://capec.mitre.org/data/definitions/469.html) — HTTP flood pattern
