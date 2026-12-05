# Mechanism: THC-Hydra HTTP password guessing

**Who is who:** the attacker is the lab's `generator` service, a stdlib HTTP client replaying THC-Hydra's request shapes; the victim is the `victim` service, nginx answering 200 to every request. Docker gives them new addresses on every run: each trace's document opens with them.

```mermaid
sequenceDiagram
  participant A as generator (Hydra emulator)
  participant V as victim (nginx)
  loop 25 guesses
    A->>V: POST /login.php username=admin&password=<guess> (User-Agent Mozilla/5.0 (Hydra))
    V-->>A: 200
  end
  loop 5 guesses
    A->>V: GET /admin/ Authorization Basic (User-Agent Mozilla/4.0 (Hydra))
    V-->>A: 200
  end
```

Hydra sends one login attempt per request with a fixed default User-Agent that names the tool (hydra-http-form.c adds "Mozilla/5.0 (Hydra)", hydra-http.c writes "Mozilla/4.0 (Hydra)"). A detector keys on that User-Agent (rule 1092301) and, independent of the header, on many password posts from one source in a short window (rule 1092302: 10 in 60 s). This lab replays those request shapes with a stdlib client (not the hydra binary) against a real nginx.

## attack.pcap

```mermaid
sequenceDiagram
  participant A as generator
  participant V as victim
  A->>V: 1 GET + 25 POST /login.php + 5 GET /admin/ (Hydra User-Agents), 0.2 s apart
```

Rules 1092301 and 1092302 fire. Lab capture.

## benign.pcap

```mermaid
sequenceDiagram
  participant A as generator (browser-like client)
  participant V as victim
  A->>V: GET login page, 2 login POSTs, browsing, 1 Basic-auth GET (curl), 1 password-change POST
```

Normal use of the same page: no Hydra User-Agent and only 3 posts carrying a password field, under the threshold of 1092302. Both rules stay silent. Lab capture.

## References
- [THC-Hydra hydra-http-form.c](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http-form.c) — default User-Agent "Mozilla/5.0 (Hydra)"
- [THC-Hydra hydra-http.c](https://github.com/vanhauser-thc/thc-hydra/blob/master/hydra-http.c) — default User-Agent "Mozilla/4.0 (Hydra)"
- [T1586.001](https://attack.mitre.org/techniques/T1586/001/) — dataset label
- [T1110.001](https://attack.mitre.org/techniques/T1110/001/) — password guessing
