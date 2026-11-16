# 230.arp_spoof_dup_mac — Lab

## What it simulates
ARP spoofing: one target IP (192.168.47.1) receives ARP replies from three different MAC addresses (aa:bb:cc:dd:ee:01, :02, :03). The rule fires when two consecutive replies for the same ar_sip have different ar_sha values.

## How to regenerate
```bash
cd check/lab/230.arp_spoof_dup_mac
python3 attack.py    # generates attack.pcap (4 packets)
python3 benign.py    # generates benign.pcap (6 packets)
```

## Expected alert count
- attack.pcap: 2 alerts (reply 2 vs reply 1, reply 3 vs reply 2)
- benign.pcap: 0 alerts (each IP has exactly one MAC)
