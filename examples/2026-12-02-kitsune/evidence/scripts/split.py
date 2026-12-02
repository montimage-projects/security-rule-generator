#!/usr/bin/env python3
"""Describe each Kitsune capture and fix its train/execute split.

Usage: split.py <extracted dataset dir>   (prints captures.tsv on stdout)

Split rule (issue #89): the eight surveillance captures train on the first
1,000,000 packets; Mirai splits at 52.0 minutes after its first packet, unless
the first label=1 packet falls before that, in which case it splits at the
first label=1 packet (reported in the split_rule column).
Packet indexes are 1-based, like frame.number / pcap_cnt / pkt_num.
"""
import glob, os, subprocess, sys

def labels(path):
    vals = []
    with open(path) as f:
        for line in f:
            s = line.strip().split(',')[-1].strip().strip('"')
            if s in ('0', '1', '0.0', '1.0'):
                vals.append(int(float(s)))
    return vals

def capinfo(p):
    out = subprocess.run(['capinfos', '-T', '-r', '-c', '-E', '-a', '-e', '-S', p],
                         capture_output=True, text=True).stdout.strip().split('\t')
    # file, encapsulation, packets, first ts, last ts
    return out

def ts_at_minutes(pcap, minutes):
    """1-based index of the first packet at or after first_ts + minutes."""
    r = subprocess.run(['tshark', '-n', '-r', pcap, '-T', 'fields', '-e', 'frame.time_relative'],
                       capture_output=True, text=True)
    for i, line in enumerate(r.stdout.splitlines(), 1):
        if float(line) >= minutes * 60:
            return i
    return None

root = sys.argv[1]
print('\t'.join(['name', 'pcap', 'labels', 'encap', 'packets', 'n_labels', 'n_attack',
                 'first_attack', 'split', 'split_rule', 'first_ts', 'last_ts']))
pcaps = glob.glob(os.path.join(root, '**', '*_pcap.pcap*'), recursive=True)
for pcap in sorted(p for p in pcaps if p.endswith(('.pcap', '.pcapng'))):
    name = os.path.basename(os.path.dirname(pcap))          # arp_mitm, os_scan, ...
    lab = glob.glob(os.path.join(os.path.dirname(pcap), '*_labels.csv'))
    lab = lab[0] if lab else ''
    ci = capinfo(pcap)
    encap, npk, t0, t1 = ci[1], int(ci[2]), ci[3], ci[4]
    lv = labels(lab) if lab else []
    first = next((i for i, v in enumerate(lv, 1) if v == 1), 0)
    if 'mirai' in name.lower():
        split = ts_at_minutes(pcap, 52.0)
        rule = 'time-52.0min'
        if first and split and first < split:
            split, rule = first, 'first-attack-packet (52.0 min was after it)'
    else:
        split, rule = 1000001, 'first-1M-packets'
    # split = 1-based index of the first execute packet
    print('\t'.join(map(str, [name, pcap, lab, encap, npk, len(lv), sum(lv), first, split, rule, t0, t1])))
