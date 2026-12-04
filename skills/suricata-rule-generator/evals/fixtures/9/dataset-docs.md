# IoTBot-Infection (example dataset documentation, eval fixture)

Captures from a small IoT network in which one device is infected by a Mirai-style bot that scans for telnet (TCP 23 and 2323) and brute-forces logins.

## Labelling

From the infected device's first scan packet to the end of the capture, every packet that device sends is labelled 1 (malicious): its telnet scan, its brute-force logins, its ARP broadcasts and its other traffic. All other packets are labelled 0. Labels are per packet, in labels.csv (frame number, label).
