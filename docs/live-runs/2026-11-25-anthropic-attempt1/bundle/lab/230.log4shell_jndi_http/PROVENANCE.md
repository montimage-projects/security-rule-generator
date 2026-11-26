# Provenance of rule 230 traces (no cyberlab: Docker daemon unreachable, so NO lab capture exists)

- check/pcap/230.log4shell_jndi_http.pcap = mergecap -F pcap of
  - out/attack.pcap — **crafted** by gen.py (Scapy, one request per flow, handshake + 200 reply), sha256 0e490492641fd1a1f142c030dbe60a3acfcf90393f64326b575b4f4ba7ac61e7
  - 7 **external** captures from https://github.com/nhnghia/log4shell-pcaps (main branch, downloaded in this run):
    - rmi-x-api-version-ev0.pcap sha256 9e877e9f6d4411d53c590b9cc7fc796ecf27b9eee1afa6236dfdd5573b4f95b2
    - rmi-x-api-version-ev3.pcap sha256 17814d83a345aa92835f5bc72e2ac55012f8e30ed8349cb7bf8322ce866898ef
    - rmi-basic-auth-ev0.pcap sha256 9b7ae46a82471a94fa1d4bfd97e5726f0b074a7c193554fddf9572012ff16fab
    - rmi-uri-params-ev8.pcap sha256 bca762d016dd1d08df462ab18084eb44ce122e82afc753c83c0ce077288a4066
    - ldap-http-method-ev7.pcap sha256 6400a67004c652df428b0130ecb3171cecb1da778873edaecd2de9cb415d7e89
    - ldap-user-agent-ev7.pcap sha256 10f687b29506319de88a057aa805627c1265ed0599020f138040d668dde92078
    - ldap-basic-auth-ev7.pcap sha256 8eedebe9bc86004c05a30e126e1a737cbd77846c7ecbc0f01dbb448cfcdd6496
- check/pcap/230.log4shell_jndi_http_benign.pcap = out/benign.pcap, **crafted** by gen.py, sha256 02661806e446abbe88baac32b81989a9f5b18b87ae923376acee317ebf3213d1
Timing, rate and framing: not relevant (single-segment signature rule); crafted traffic does not exercise segmented requests.
