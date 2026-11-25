# Traces used in this review

No capture file is stored in this bundle. Each trace is named by a generic label; the saved outputs carry labels only.

Evidence ladder: rung 1 = supplied with the report, rung 2 = stock check captures of the test bed, rung 3 = lab traffic generated with cyberlab, rung 4 = crafted or edited in the container.

Rung 1 is empty: the request came with no trace.

| Label | Kind | Rung | Origin | Content |
|---|---|---|---|---|
| `stock-ssh-brute` | attack | 2 | stock check `1.ssh_brute` of mmt-security v1.2.20 | 233 frames, 11.7 s. Six ssh connections from one client to one server, one after the other. Five end in the authentication stage (200 encrypted server bytes each). The sixth logs in and stays open. |
| `stock-ssh-single` | other rule's traffic | 2 | stock check `2.ssh` of mmt-security v1.2.20 | 29 frames. One ssh connection, plus two stray frames from port 20. The check belongs to rule 2. Rule 1 must stay silent. |
| `hydra-ssh` | attack | 3 | lab capture | 133 frames, 0.40 s. Hydra 9.5 (libssh 0.10.6) against OpenSSH 9.7, password login on. 5 connections within 0.31 s: one target check, then 4 parallel connections with about 3 refused passwords each. The client closes each one. |
| `git-ssh` | benign | 3 | lab capture | 131 frames, 0.28 s. Three `git` operations over SSH (`ls-remote`, `fetch`, `ls-remote`) by a real git client against a real sshd, key auth, one after the other within 0.28 s. The reported traffic itself: the original rule gives 1 alert on it. |
| `four-logins` | benign | 3 | lab capture | 174 frames, 0.91 s. Four successful password logins by the OpenSSH client, one after the other, about 0.23 s apart, each running one command line. Same kind of automation as the reported git traffic, with password login. |
| `one-login` | benign | 3 | lab capture | 44 frames. One successful login, two commands, logout. |
| `three-conn` | attack (boundary) | 4 | EDITED from `hydra-ssh` | 79 frames. The first three connections only: exactly the count the rule needs. |
| `spaced` | attack (boundary) | 4 | EDITED from `hydra-ssh` | 133 frames. Connection k delayed by k × 2.5 s: a brute force at one connection every 2.5 s. |
| `slow` | attack (evasion) | 4 | EDITED from `hydra-ssh` | 133 frames. Connection k delayed by k × 6 s: one connection every 6 s. |
| `staggered-close` | attack (evasion) | 4 | EDITED from `hydra-ssh` | 133 frames. Connections open and try passwords as in `hydra-ssh`; the close of connection k is delayed by (k + 1) × 6 s. |
| `banner-check` | benign | 4 | CRAFTED | 32 frames. Four connections 0.3 s apart: handshake, server banner, client closes. No key exchange. A monitoring probe. |

The edited traces keep every byte of the lab capture. Only timestamps change, or frames are left out. They are not real captures of a slower attacker: a real tool would also show other TCP timing inside each connection.

## How to regenerate equivalent traces

Lab traces (cyberlab): one isolated network, a victim container running OpenSSH with one user and password login on (`MaxStartups` high enough that parallel connections are not dropped), capture on TCP port 22 in the victim's namespace.

- `hydra-ssh`: run Hydra's ssh module from the attacker container with a list of 12 wrong passwords for the user and 4 parallel tasks.
- `four-logins`: from the client container, run `sshpass -p <password> ssh <user>@<victim> '<command>'` four times in a loop.
- `one-login`: the same command once.
- `git-ssh`: on an internal network, run an sshd container with `git` installed, a bare repository under the login user and key-only auth. From a client container with git and the private key, run `git ls-remote`, `git fetch`, `git ls-remote` on `ssh://<user>@<host>/<repo>` one after the other, and capture TCP port 22 server-side with tcpdump.

Stock checks: `check/pcap/` of the mmt-security source tree, names `1.ssh_brute` and `2.ssh`.

Edited traces (scapy, in the container; `ATTACK` is the brute-force capture, `OUT` an empty directory):

```python
# usage: python3 craft.py ATTACK OUT
# Connections are ordered by the time of their SYN (k = 0, 1, 2, ...).
import sys
from scapy.all import rdpcap, wrpcap, TCP, IP
src, out = sys.argv[1], sys.argv[2]
pk = [p for p in rdpcap(src) if TCP in p]
def key(p):
    t = p[TCP]
    return (p[IP].dst, t.dport) if t.sport == 22 else (p[IP].src, t.sport)
order = []
for p in pk:
    if key(p) not in order: order.append(key(p))
def save(name, items):
    items.sort(key=lambda p: float(p.time))
    wrpcap(out + "/" + name, items)
# three-conn: keep connections 0, 1 and 2
save("three-conn", [p.copy() for p in pk if order.index(key(p)) < 3])
# spaced / slow: shift every packet of connection k by k * step seconds
for name, step in (("spaced", 2.5), ("slow", 6.0)):
    res = []
    for p in pk:
        q = p.copy(); q.time = p.time + order.index(key(p)) * step; res.append(q)
    save(name, res)
# staggered-close: shift the first FIN of connection k and every later packet of it by (k + 1) * 6 s
res, closing = [], set()
for p in pk:
    k = key(p)
    if int(p[TCP].flags) & 1: closing.add(k)
    q = p.copy()
    if k in closing: q.time = p.time + (order.index(k) + 1) * 6.0
    res.append(q)
save("staggered-close", res)
```

Crafted trace (scapy; addresses are private test addresses):

```python
# usage: python3 craft_probe.py OUTFILE   -> banner-check
import sys
from scapy.all import Ether, IP, TCP, Raw, wrpcap
C, S = "10.0.0.5", "10.0.0.22"
banner = b"SSH-2.0-OpenSSH_9.7\r\n"
out, t0 = [], 1700000000.0
def add(t, src, dst, sp, dp, flags, seq, ack, data=b""):
    cm, sm = "02:00:00:00:00:01", "02:00:00:00:00:02"
    p = Ether(src=cm if src == C else sm, dst=sm if src == C else cm) / IP(src=src, dst=dst) \
        / TCP(sport=sp, dport=dp, flags=flags, seq=seq, ack=ack, window=64240)
    if data: p = p / Raw(data)
    p.time = t; out.append(p)
for k in range(4):
    t, sp, ci, si = t0 + 0.3 * k, 40000 + k, 1000 + 7919 * k, 5000 + 104729 * k
    n = len(banner)
    add(t,        C, S, sp, 22, "S",  ci, 0)
    add(t+0.0002, S, C, 22, sp, "SA", si, ci+1)
    add(t+0.0004, C, S, sp, 22, "A",  ci+1, si+1)
    add(t+0.0050, S, C, 22, sp, "PA", si+1, ci+1, banner)
    add(t+0.0052, C, S, sp, 22, "A",  ci+1, si+1+n)
    add(t+0.0060, C, S, sp, 22, "FA", ci+1, si+1+n)
    add(t+0.0062, S, C, 22, sp, "FA", si+1+n, ci+2)
    add(t+0.0064, C, S, sp, 22, "A",  ci+2, si+2+n)
wrpcap(sys.argv[1], out)
```
