# FTP Brute Force Lab

## What it simulates
FTP authentication brute force: an attacker sends repeated USER/PASS commands to an FTP server, receiving 530 (Login incorrect) responses for each attempt.

## How to run
Pcaps are generated offline using Scapy on the host (no Docker needed):
```bash
python3 -c "from scapy.all import *; ..."  # see /tmp/generate_ftp_pcap.py for full script
```
Or use Docker (requires external network for pip install):
```bash
cd check/lab/230.ftp_bruteforce
docker compose up --abort-on-container-exit attacker
docker compose down -v
```

## Expected alert count
At least 1 alert for the attack pcap (5+ failed logins from same source).
0 alerts for the benign pcap (successful login).

## Files
- `attack.pcap` — 35 packets: 8 failed USER/PASS pairs with 530 responses
- `benign.pcap` — 10 packets: successful login + QUIT
- `docker-compose.yml` — victim (vsftpd), capture (netshoot), attacker (Python/Scapy)
- `attack.py` — Docker-based generator (requires external network)
- Note: pcaps are also available in `check/pcap/230.ftp_bruteforce*.pcap`
