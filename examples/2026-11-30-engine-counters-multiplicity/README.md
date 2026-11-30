# Engine counters & alert multiplicity — experiment bundle

Reproduces the two engine claims that `skills/mmt-rule-generator/references/rule-syntax.md` makes (issue #71):

1. `counter_min`/`counter_max` are parsed and bounds-checked (`Error 13db`) but **never applied** — the FSM's packet-counter updates stay commented out in `src/lib/mmt_fsm.c` (upstream `a78a4fd` ~lines 144-157, fork `src/lib/mmt_fsm.c:158-171`).
2. A k-event `THEN` chain alerts **N − k + 1** times over a run of N consecutive matching packets (each new packet slides the chain one step).

## Contents

- `rules/901.counter_off.xml` — 2-event `THEN` chain, no counters (baseline).
- `rules/902.counter_on.xml` — identical chain plus `counter_min="100" counter_max="200"`.
- `rules/903.scan3.xml` — 3-event `THEN` chain, left-leaning (`op[e1,e2]` THEN `e3`).
- `mk_pcaps.py` — scapy script that rebuilds the three pcaps below.
- `pcaps/scan5.pcap` — 5 TCP SYN probes `10.10.0.1 → 10.10.0.2`, ports 2000-2004.
- `pcaps/scan10.pcap` — 10 TCP SYN probes `10.10.0.1 → 10.10.0.2`, ports 2000-2009.
- `pcaps/handshake5.pcap` — 5 benign TCP handshakes to port 80 (SYN/SYN-ACK/ACK each).

All rule events match SYN packets (`tcp.flags == 2`) tied by `ip.src`/`ip.dst` back-references to event 1, each new event requiring a `tcp.dest_port` different from every earlier event's.

## Rebuild and run

```bash
# 0. rebuild the pcaps (or use the committed ones)
python3 mk_pcaps.py            # needs scapy; writes ./pcaps

# 1. build the engine binaries inside the mmt-security image
#    ($SEC = mmt-security fork checkout; fork main 1efc149 when measured)
docker run --rm --memory 6g --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$SEC:/w" \
  --entrypoint sh rv313-mmtsec:24.04 -c \
  'cd /w && make -j8 compile_rule standalone LIBS="-ldl -lpthread -lxml2 -l:libmmt_tcpip.so -l:libmmt_core.so"'

# 2. compile the rules — mmt_sec_standalone loads ./rules/*.so from its cwd
mkdir -p run/rules run/out && cd run
for r in "$EX"/rules/*.xml; do
  ( cd "$SEC" && ./compile_rule "$OLDPWD/rules/$(basename "${r%.xml}").so" "$r" "-Werror" )
done

# 3. run each pcap; alerts land in run/out/<name>/mmt-security.csv
for p in scan5 scan10 handshake5; do
  "$SEC/mmt_sec_standalone" -t "$EX/pcaps/$p.pcap" -f "out/$p"
done
wc -l out/*/mmt-security.csv
```

(`$EX` = this directory.) The same flow in `mmt-rulegen-dev:local` works too — anything that gives `compile_rule` + `mmt_sec_standalone` built against the checkout's own `libmmt_*`.

## Measured results

| rule | scan5 | scan10 | handshake5 |
|---|---|---|---|
| 901 (k=2, no counters) | 4 | 9 | 0 |
| 902 (k=2, `counter_min=100` `counter_max=200`) | 4 | 9 | 0 |
| 903 (k=3, left-leaning) | 3 | 8 | 0 |

- **Counters do nothing.** 901 vs 902 output is byte-identical except the property id in column 5 — had the bounds been honoured, the 5- and 10-packet scans could only have alerted 0 times (never 100-200 packets).
- **Multiplicity is N − k + 1 exactly** (5−2+1=4, 10−2+1=9; 5−3+1=3, 10−3+1=8), so raw alert counts are never comparable between rules with different chain lengths. A right-leaning 3-event variant (`e1` THEN `op[e2,e3]`) gives the same counts.
- `handshake5` is the benign control: SYN-ACKs carry flags 0x12 and the client SYNs all go to one port, so no chain completes.

Measured 2026-11-30 on the fork build (`rv313-mmtsec:24.04`, fork `main` `1efc149`); reproduced independently in the PR #72 review.
