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

All three pcaps are Ethernet linktype (`LINKTYPE_ETHERNET`, pcap `network=1`), built as `Ether()/IP()/TCP()` with locally administered MACs — `mmt_sec_standalone` only extracts `ip.`/`tcp.` attributes from Ethernet frames; a raw-IPv4 pcap (`LINKTYPE_IPV4`, `network=228`) is read (packets counted) but matches nothing.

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

# 3. run each pcap; -f is a file *prefix* — alerts land in
#    out/<name>/mmt-security-<pid>.csv, and the out/<name> dir must already exist
for p in scan5 scan10 handshake5; do
  mkdir -p "out/$p"
  "$SEC/mmt_sec_standalone" -t "$EX/pcaps/$p.pcap" -f "out/$p/"
done
wc -l out/*/mmt-security-*.csv

# 4. split the totals by property id (column 5) to reproduce the table below
for p in scan5 scan10 handshake5; do for prop in 901 902 903; do
  printf '%s rule %s: ' "$p" "$prop"
  grep -c ",$prop," out/"$p"/mmt-security-*.csv || true
done; done
```

(`$EX` = this directory.) The same flow in `mmt-rulegen-dev:local` works too — anything that gives `compile_rule` + `mmt_sec_standalone` built against the checkout's own `libmmt_*`.

Real output of a fresh run (fork `main` `1efc149`, `rv313-mmtsec:24.04`, pcaps rebuilt by `mk_pcaps.py`):

```text
           5 messages received
          11 alerts generated
          10 messages received
          26 alerts generated
          15 messages received
           0 alerts generated
    0 out/handshake5/mmt-security-3835903.csv
   26 out/scan10/mmt-security-3835901.csv
   11 out/scan5/mmt-security-3835899.csv
   37 total
scan5 rule 901: 4
scan5 rule 902: 4
scan5 rule 903: 3
scan10 rule 901: 9
scan10 rule 902: 9
scan10 rule 903: 8
handshake5 rule 901: 0
handshake5 rule 902: 0
handshake5 rule 903: 0
```

Each `.csv` line count is the sum over all three loaded rules — the per-rule split is what the table below shows. (The `<pid>` in the filenames is the run's process id, so the numbers differ from run to run.)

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
