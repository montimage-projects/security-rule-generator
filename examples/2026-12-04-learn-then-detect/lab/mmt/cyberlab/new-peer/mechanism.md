# Mechanism: multi-client baseline, then a first contact from a new peer

**Who is who:** the `victim` is nginx at `192.0.2.140` on TCP port 80; the `generator` at `192.0.2.141` and `client-a` at `192.0.2.142` keep the baseline; `client-b` at `192.0.2.143` is the new peer. The capture shares the victim's network namespace, so every client-victim request and response is visible.

This lab is a copy of the `multi-client-baseline` template (cyberlab #32) whose `baseline_client.py` gains two modes and drops the template's four: only the start time of client-b changes. Nothing else differs: same images, addresses, pacing (generator every 0.6 s, client-a every 0.9 s, client-b every 1.1 s) and capture filter.

## new-peer.pcap

Roles: victim = 192.0.2.140, generator = 192.0.2.141, client-a = 192.0.2.142, new peer = 192.0.2.143

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b new peer
  participant G as Generator benign host
  participant V as Victim nginx
  Note over A,V: first 8 s, generator and client-a only
  A->>V: HTTP GET port 80
  G->>V: HTTP GET port 80
  Note over B: silent for startup + learning window + 1 s
  loop after the learning window
    B->>V: first HTTP GET port 80 (new host pair)
    A->>V: HTTP GET port 80
    G->>V: HTTP GET port 80
  end
```

## new-peer-benign.pcap

Roles: victim = 192.0.2.140, generator = 192.0.2.141, client-a = 192.0.2.142, client-b = 192.0.2.143

```mermaid
sequenceDiagram
  participant A as Client-a benign host
  participant B as Client-b benign host
  participant G as Generator benign host
  participant V as Victim nginx
  loop whole run
    A->>V: HTTP GET port 80
    B->>V: HTTP GET port 80
    G->>V: HTTP GET port 80
  end
```

## References

No public reference found.
