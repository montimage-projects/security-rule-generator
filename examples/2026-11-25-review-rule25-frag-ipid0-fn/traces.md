# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt` and `candidates.txt`; `session-shape.txt` lists the packets of every reproduction and benign trace.
Rungs of the evidence ladder: 1 = the report's words, 2 = traces the report ships (none here), 3 = lab captures, 4 = the stock check suite of the test bed (mmt-security fork at 1f4a603). Traces written by a script with no network are **crafted (synthetic)** and labelled so everywhere.

Overlapping or reverse-order fragments never come from a normal IP stack, so every attack trace here is synthetic: the stock checks were made by a generator too (fixed epoch timestamps, 10.1.0.x addresses), and the review's own attack traces are written with scapy 2.5.0 (`craft_traces.py`).

## Stock checks (rung 4)

| Label | Kind for rule 25 | Content |
|---|---|---|
| `stock-reverse` | attack | `25.ip_frag_overlap_reverse`: one ICMP datagram (ID 0x2222) in 2 fragments, last fragment first (offset 16, MF=0, 32 data bytes), then offset 0, MF=1, 24 data bytes, 0.5 ms later; bytes 16-23 overlap. 2 frames, 180 bytes. The only stock check where rule 25 alerts. |
| `stock-linux-benign` | benign | `24.25.ip_frag_linux_benign`: Linux ICMP echo requests and replies (3008- and 8008-byte datagrams) and two 20008-byte datagrams, fragmented by the kernel in order, no overlap. 66 frames, 88516 bytes, nonzero IDs. |
| `stock-trains-benign` | benign | `24.25.ip_frag_trains_benign`: 6 ICMP echo datagrams of 3980 bytes in 3 fragments each, 3 in order and 3 in reverse order, no overlap. 18 frames, 24804 bytes, nonzero IDs. |
| `stock-25-unordered-old` | silent | `25.ip_frag_overlapping_unordered`: rule 23's out-of-order tiny fragments (ID 1, 8-byte fragments that touch but do not overlap). Its name is older than the strict overlap test of commit c090083; rule 25 has given 0 alerts on it since then, before and after this fix. 9 frames. |
| `stock-21-frag-off`, `stock-22-frag-size`, `stock-23-frag-overlapping`, `stock-24-inorder`, `stock-24-overlapping`, `stock-9-frag-min-size`, `stock-53-overrun-udp`, `stock-51-53-ping-of-death`, `stock-8-ip-options` | silent | The stock checks of the other fragment rules (21, 22, 23, 24, 9, 53, 51) and of rule 8 (IP options, fragmented). 2 to 45 frames each. |
| `stock-19-sqli` | silent | `19.SQLI`: two TCP datagrams of 6 tiny fragments each, both with ID 1 (an ID reused across datagrams). The second datagram's first fragment (offset 0, 8 data bytes) follows the first datagram's last fragment (offset 40) by 5 ms, but 8 bytes do not reach offset 40, so it is no overlap: 0 alerts before and after. |

None of the 97 stock checks holds a fragment with ID 0 (surveyed with tshark), which is why the stock suite never showed the miss.

## Lab capture (rung 3)

Made with cyberlab 1.4.0 on an isolated Docker network with no route out: a generator container (python:3.12-slim with scapy 2.5.0 installed in a built image) and a victim container (python:3.12-slim, a UDP sink on 9999 and a TCP echo on 8080). Captured in the victim's network namespace with tcpdump, filter `ip`. The generator script is `lab_generator.py`.

| Label | Kind for rule 25 | Content |
|---|---|---|
| `lab-benign-id0` | benign | 47 frames, 8954 bytes. Real Linux kernel traffic: 6 UDP datagrams from an unconnected socket with DF set (this kernel gave them nonzero IDs), 3 TCP sessions to the victim whose SYN-ACKs carry DF and ID 0, one 4000-byte UDP datagram fragmented by the kernel in 3 fragments (nonzero ID); plus 3 scapy datagrams with ID 0 in 2 non-overlapping fragments, each followed under 1 ms later by a kernel DF UDP packet. One bridge IGMP report. |

The lab could not deliver the attack. Two lab modes, `attack-id0` (the same 3 reverse overlapping ID-0 datagrams as `crafted-labshape-id0`) and `attack-id8738` (the same with ID 0x2222), each captured **0 frames**: the Docker bridge between the containers runs netfilter defragmentation, which reassembles fragments before forwarding them and drops any datagram whose fragments overlap, whatever its ID. The same bridge reassembled the benign ID-0 datagrams and sent them on refragmented in forward order, so `lab-benign-id0` shows them offset 0 first although the generator sent the last fragment first. One attempt per attack mode; then the attack shape was crafted offline (below). The generator script was edited after the attack runs, in the benign branch only (a socket option constant), so the attack branch is the one that ran.

## Crafted (synthetic, rung 4): `craft_traces.py`, scapy 2.5.0, no network

| Label | Kind for rule 25 | Content |
|---|---|---|
| `crafted-reverse-id0` | attack | The reproduction. `stock-reverse` with the IP ID of both fragments set to 0 and the header checksums recomputed; nothing else changed. 2 frames, 180 bytes. Expected 1 alert. |
| `crafted-labshape-id0` | attack | What the lab's `attack-id0` mode sends: 3 UDP datagrams to port 9999, ID 0, each in 2 overlapping fragments, last fragment first (offset 16, MF=0, 32 bytes; then offset 0, MF=1, 24 bytes with other content in bytes 16-23, 0.5 ms later), datagrams 200 ms apart. 6 frames, 492 bytes. Expected 3. |
| `crafted-lower-mf0` | attack | 2 datagrams (ID 0, then ID 13107) whose second fragment has the lower offset and MF=0: offset 32 MF=1 16 bytes, then offset 16 MF=0 24 bytes, so bytes 32-39 arrive twice (a conflicting end of datagram). It exercises the `ip.frag_offset > 0` half of the new fragment test. 4 frames, 304 bytes. Expected 2 (the original catches the ID-13107 pair only). |
| `crafted-benign-id0-df` | benign | 3 times, 500 ms apart: an ID-0 datagram in 2 non-overlapping fragments sent last fragment first (offset 64 MF=0 8 bytes, then offset 0 MF=1 64 bytes), then 1 ms later an unfragmented UDP packet with DF and ID 0, 228 bytes, to the same host. 9 frames, 1314 bytes. ID 0 is legal on fragmented datagrams (RFC 6864) and a counter-based stack reaches it once in 65536 datagrams; DF packets with ID 0 are what Linux sends where it has no per-socket counter (its SYN-ACKs in `lab-benign-id0`). This is the trace that shows why the guard existed. |
| `crafted-idreuse-unfrag` | benign | A last fragment (offset 16, MF=0, 32 bytes) followed 0.5 ms later by an unfragmented packet (MF=0, offset 0, no DF, 44 bytes) reusing its ID, once with ID 8738 and once with ID 0. No receiver reassembles a complete datagram with fragments, so no overlap exists. 4 frames, 336 bytes. The original alerts on the ID-8738 pair; it shows the one behaviour change of the fix for nonzero IDs. |

The crafted traces carry documentation-range addresses (198.51.100.0/24). Timing in them is written by the script, not measured.
