#!/usr/bin/env python3
"""Flow counting helpers for the benign subset.

  flowcount.py --norm        stdin "<key>\t<epoch>" -> same with the key
                             direction-normalised (bidirectional flows)
  flowcount.py [T ...]       stdin sorted by key then time (LC_ALL=C sort);
                             prints packets, distinct keys, and flows split
                             on idle gaps > T seconds (default 120 600)

key = proto|src|dst|sport|dport (ICMP: 1|src|dst|type|id). Internal-to-
internal packets captured on both hosts land on the same key at almost the
same time, so they never open a second flow.
"""
import sys

if sys.argv[1:2] == ['--norm']:
    out = sys.stdout.write
    for line in sys.stdin:
        key, _, ts = line.partition('\t')
        p, s, d, sp, dp = key.split('|')
        if (s, sp) > (d, dp):
            key = '|'.join((p, d, s, dp, sp))
        out(key + '\t' + ts)
    sys.exit()

timeouts = [float(t) for t in (sys.argv[1:] or ['120', '600'])]
packets = keys = 0
idle = {T: 0 for T in timeouts}
cur = last = None
for line in sys.stdin:
    key, _, ts = line.partition('\t')
    t = float(ts)
    packets += 1
    if key != cur:
        keys += 1
        for T in timeouts: idle[T] += 1
        cur = key
    else:
        for T in timeouts:
            if t - last > T: idle[T] += 1
    last = t
print('packets', packets)
print('keys', keys)
for T in timeouts:
    print('idle%g' % T, idle[T])
