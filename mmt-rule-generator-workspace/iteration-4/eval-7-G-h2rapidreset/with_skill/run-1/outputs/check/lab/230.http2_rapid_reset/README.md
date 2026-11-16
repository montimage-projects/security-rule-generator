# CVE-2023-44487 HTTP/2 Rapid Reset Lab

## What it simulates
A client opens HTTP/2 streams with HEADERS frames and immediately cancels each with RST_STREAM frames, simulating the HTTP/2 Rapid Reset DDoS attack.

## How to run
```bash
docker compose up --abort-on-container-exit attacker
```

## Expected alert count
1+ alerts on attack.pcap (one per HEADERS→RST_STREAM pair)
0 alerts on benign.pcap
