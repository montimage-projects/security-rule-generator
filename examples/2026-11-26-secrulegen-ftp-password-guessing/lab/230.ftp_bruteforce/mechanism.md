# Mechanism: FTP brute force (password guessing)

**Who is who:** the attacker is the lab's `generator` service (Python `ftplib`, one control connection per guess); the victim is the `victim` service (ProFTPD on TCP 21, one account). Docker gives them new addresses on every run: each trace's document (`out/<trace>.md`) opens with them.

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (ProFTPD, TCP 21)
  loop one TCP connection per guess
    V-->>A: 220 banner
    A->>V: USER testuser
    V-->>A: 331 password required
    A->>V: PASS guessed password
    Note over V: the server delays each failure
    V-->>A: 530 not logged in
  end
  Note over A,V: many 530 replies to one client in a short window is guessing
```

An attacker who knows or guesses a user name tries one password after another against the FTP login until one works. FTP (RFC 959) authenticates in cleartext on the control channel (TCP 21): the client sends `USER <name>`, the server answers `331` (password required), the client sends `PASS <password>`, and the server answers `230` (logged in) or `530` (not logged in). Each wrong guess therefore leaves a `PASS` request followed by a `530` reply on the wire.

What a detector keys on is the rate: many `530` replies to the same client, for the same user, within a short window. One failed login is a typing mistake; five or more in a few seconds is guessing. ProFTPD delays each `530`, which makes the timing in the trace realistic for a time-window rule.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (ProFTPD)
  loop 8 guesses, each on its own TCP connection
    A->>V: USER testuser, then PASS with a common password
    V-->>A: 530 Login incorrect
  end
  Note over A,V: no guess succeeds: no 230 reply
```

Eight logins as `testuser` with common passwords (`123456`, `password`, `admin`, `qwerty`, `letmein`, `root`, `test`, `ftp`), each on its own TCP connection, each answered by `530`.

## attack-session.pcap

```mermaid
sequenceDiagram
  participant A as Attacker (generator)
  participant V as Victim (ProFTPD)
  loop 3 control connections
    loop 3 guesses on the same connection
      A->>V: USER testuser, then PASS with a common password
      V-->>A: 530 Login incorrect
    end
  end
  Note over A,V: no guess succeeds: no 230 reply
```

Nine guesses (`123456`, `password`, `admin`, `qwerty`, `letmein`, `root`, `test`, `ftp`, `welcome`), three per control connection (ProFTPD allows three failed logins per session), each answered by `530`. Real capture; rule 230 fires because it keys on the server/client address pair, not on the TCP port.

## benign.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (ProFTPD)
  C->>S: USER testuser
  S-->>C: 331 password required
  C->>S: PASS with the right password
  S-->>C: 230 logged in
  C->>S: LIST, then QUIT
  S-->>C: listing, 221 goodbye
```

One login with the right password, a file listing and `QUIT`. No `530` reply.

## benign-typo.pcap

```mermaid
sequenceDiagram
  participant C as Client (generator)
  participant S as Server (ProFTPD)
  C->>S: USER testuser, PASS with a mistyped password
  S-->>C: 530 Login incorrect
  C->>S: USER testuser, PASS with the right password
  S-->>C: 230 logged in
  C->>S: LIST, then QUIT
```

A user who mistypes the password once and then logs in: exactly one `530` reply followed by `230`. Real capture; it is under rule 230's threshold of 5 x 530 in 60 s, so the rule stays silent.

## References

- [RFC 959: File Transfer Protocol](https://www.rfc-editor.org/rfc/rfc959) — the `USER`/`PASS` commands and the `230`, `331` and `530` replies.
- [MITRE ATT&CK T1110.001: Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) — the technique and how it is detected.
- [CWE-307: Improper Restriction of Excessive Authentication Attempts](https://cwe.mitre.org/data/definitions/307.html) — the weakness the attack exploits.
