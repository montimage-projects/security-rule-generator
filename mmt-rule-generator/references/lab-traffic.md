# Lab: generate attack traffic

Read this in Step 6 when an attack variant has no evidence pcap. Goal: a **reproducible** attack pcap plus a benign pcap of the same protocol. Lab files live in `check/lab/<id>.<short_name>/` and are committed with the rule.

Contents: [Choose the generator](#choose-the-generator) · [Docker lab rules](#docker-lab-rules) · [Validated examples](#validated-examples) · [Run, verify, tear down](#run-verify-tear-down) · [Scapy offline](#scapy-offline-pcaps) · [Provenance](#provenance-in-the-report)

## Choose the generator

| The rule depends on… | Generator | Why |
|---|---|---|
| a time window, rate, threshold, or request/response order | **Docker lab with the real server** (required) | real servers add delays (vsftpd waits ~1 s per failed login) and real stacks pack several frames into one TCP segment; crafted pcaps hide both |
| a field value or payload pattern in single packets | Scapy offline is enough; a lab capture is better | deterministic, no network |
| protocol framing (several messages per segment: HTTP/2, SCTP chunks, TLS records) | Docker lab | DPI may report only the first message per segment — only real packing reveals it |

A rule whose window/threshold was tested only on crafted pcaps is not COMPLETE: report the timing as UNTESTED.

## Docker lab rules

Each rule exists because a test run broke it:

1. **Cleartext only.** MMT-DPI cannot see inside TLS. Use HTTP or h2c on port 80, FTP not FTPS, etc. (A run using nginx on 443 with a certificate produced no usable HTTP/2 attributes.)
2. **Isolated network, nothing published:** `networks: { lab: { driver: bridge, internal: true } }`, no `ports:`. Check: `grep -nE 'ports:|internal: false' docker-compose.yml` prints nothing.
3. **No package install at run time.** `internal: true` has no DNS, so `pip install` inside `command:` fails and the attack never runs. Either use the standard library (`ftplib`, `http.client`, `smtplib`, `socket`) on `python:3.12-slim`, or install in an image built from a Dockerfile (`build: ./attacker`) — the build step has network access.
4. **Name the project** (`name: lab-<short_name>`) so teardown targets only this lab.
5. **Capture reliably:** `tcpdump --immediate-mode -U -w /out/${PCAP:-attack}.pcap`, a capture healthcheck (`test -s /out/${PCAP:-attack}.pcap`) and `depends_on: capture: {condition: service_healthy}` for the attacker — copy them from the examples.
6. **Harmless payloads, lab hosts only:** never target an external host; strip reverse shells, persistence and exfiltration from PoCs.

## Validated examples

Copy the closest one into `check/lab/<id>.<short_name>/` and adapt. Both were run end-to-end and produced the traffic described.

| Example | Pattern | Produced |
|---|---|---|
| `assets/lab-examples/ftp-stdlib-client/` | vsftpd victim, `ftplib` attacker (no install), tcpdump sidecar, `MODE=attack\|benign` | attack: 8 real `530 Login incorrect` replies, 1 s apart; benign: one `230` login |
| `assets/lab-examples/h2c-built-client/` | nginx `http2 on` on port 80 (h2c), attacker image built with `h2`, `MODE=attack|benign` env switch | 100 HEADERS+RST_STREAM streams; benign 10 normal streams |

## Run, verify, tear down

Run each mode with the script — it encodes the procedure that proved reliable (isolation check, build, `up -d`, wait for the attacker, 2 s grace so libpcap flushes, stop capture, `down -v`, verify nothing is left):

```bash
scripts/run_lab.sh check/lab/<id>.<short_name> attack    # -> out/attack.pcap
scripts/run_lab.sh check/lab/<id>.<short_name> benign    # -> out/benign.pcap
```

It must print `PASS lab <mode>: ..., N packets, teardown clean`. Two failures it prevents, both seen in test runs: `docker compose up --abort-on-container-exit attacker` and stopping the capture right after the attacker exits produced **empty pcaps**; a lab left running after the run.

Then verify the capture **before** writing or testing a rule:

1. `capinfos -c out/attack.pcap` — more than the handshake.
2. `tshark -r out/attack.pcap -Y '<attack filter>'` — the attack messages are there (e.g. `ftp.response.code==530`, `http2.type==3`) and come from the lab addresses.
3. `scripts/probe_attrs.sh out/attack.pcap <attributes>` — MMT-DPI extracts them **with the same counts and values tshark shows**. A smaller count (e.g. tshark 100 RST_STREAM, MMT 0) means DPI misses messages: treat as WORKAROUND/GAP (`dpi-gap.md`), not as a rule bug.
4. If `docker compose up` printed an error or the attacker exited non-zero, fix the lab; never fall back silently to a crafted pcap.

Copy the verified pcaps to `check/pcap/<id>.<short_name>.pcap` (and `<id>.<short_name>_benign.pcap` if registered). No other files go into `check/pcap/`.

## Scapy offline pcaps

For field-level and payload-variant tests. Install Scapy in a throwaway venv when missing: `python3 -m venv /tmp/scapy-venv && /tmp/scapy-venv/bin/pip install -q scapy`.

- **Always add an `Ether()` layer** — without it the pcap is raw-IP link type and MMT-DPI extracts nothing.
- **Send a full TCP handshake before application payloads**, on the protocol's standard port, or the dissector never classifies the flow.

```python
from scapy.all import Ether, IP, TCP, Raw, wrpcap
C, S = "10.0.0.1", "10.0.0.2"
Ec = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
Es = Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")
def flow(sport, payload, dport=80):
    return [Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=dport, flags="S", seq=100),
            Es/IP(src=S, dst=C)/TCP(sport=dport, dport=sport, flags="SA", seq=500, ack=101),
            Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=dport, flags="A", seq=101, ack=501),
            Ec/IP(src=C, dst=S)/TCP(sport=sport, dport=dport, flags="PA", seq=101, ack=501)/Raw(payload)]
pkts  = flow(40001, b"GET / HTTP/1.1\r\nHost: v\r\nUser-Agent: <variant 1>\r\n\r\n")   # one flow per variant
pkts += flow(40002, b"GET /?q=<variant 2, url-encoded> HTTP/1.1\r\nHost: v\r\n\r\n")
wrpcap("variants.pcap", pkts)
```

## Provenance in the report

For every pcap the report names its origin: `repo` (path), `public` (URL + SHA-256), `lab capture` (lab dir, server image and version), or `crafted` (generator script). Calling a crafted pcap a lab capture is a false claim.
