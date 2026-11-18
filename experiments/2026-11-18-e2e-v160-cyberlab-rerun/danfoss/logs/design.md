# Step 3 — Explain and design (rule 230)

## Attack in plain words
Danfoss AK-SM / AK-SC supermarket system managers expose an HTTP "XML interface" (POST to `/html/xml.cgi`,
body `<cmd action="...">`) that monitoring systems use to read and write refrigeration parameters.
Legitimate clients authenticate in every request (user/pass or auth/acct attributes, or an `AKSM-Auth` header).
On the EOL AK-SM 800 and AK-SC 255/355 a published authentication bypass (Synacktiv 2023) gives admin access
through this interface, which the 2026 attackers used before forcing defrost or raising setpoints.
Danfoss states these units must never face the public internet, so any XML-interface command reaching one
from outside the store's integration hosts is the first observable step of the attack.

## Design
| Event | Packet | Condition | Back-refs | Window |
|---|---|---|---|---|
| 1 | HTTP request (client → controller), any TCP port | `http.method == 'POST'` and URI path (before `?`), case-insensitive, ends with `/xml.cgi` (covers `/html/xml.cgi` and `/xml.cgi`, [A] p.10/p.18), percent-decoded | — | — |
| 2 | same packet | `(ip.src != ip.dst)` (prints the address pair) | — | delay 0 |

Rule type: `THEN`, delay 0, `type_property="ATTACK"`, single-packet signature (pattern of rule 77).

## False positives
- Legitimate BMS/monitoring clients (Danfoss StoreView, Enterprise, third-party integrators) send the same request
  shape → alert. Mitigation: deploy on the internet edge / untrusted segments; allow-list known integrator IPs.
- Other products exposing an `xml.cgi` POST endpoint (unknown) → alert.
## False negatives
- Bypass request on a URI other than `xml.cgi` (bypass marker unverified — Q1); TLS without decryption.

## Open decisions (unattended → recommendation applied, see questions.md Q3–Q4)
