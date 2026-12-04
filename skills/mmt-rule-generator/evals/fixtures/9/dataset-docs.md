# HomeCam-MitM (example dataset documentation, eval fixture)

Captures from a home camera network: one IP camera (192.168.2.13), one DVR (192.168.100.5) and an attacker laptop on the same LAN.

## Labelling

During the ARP MitM attack, every packet the attacker relays between the camera and the DVR is labelled 1 (malicious). The attacker's ARP replies are labelled 0. All other packets are labelled 0. Labels are per packet, in labels.csv (frame number, label).
