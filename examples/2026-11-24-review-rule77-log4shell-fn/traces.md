# Traces

No capture is stored in this bundle. Each entry describes one trace label used in `recall-guard.txt` and `candidates.txt`.
Rungs of the evidence ladder: 1 = supplied with the request (none here), 2 = stock check captures of the test bed, 3 = lab captures, 4 = crafted or edited in the container.

## Stock check (rung 2)

| Label | Kind | Content |
|---|---|---|
| `stock-check-77` | attack | The only stock check of mmt-security v1.2.20 that carries rule 77 (`77.log4shel_ldap_uri_params_ev0_1request`): a real exploit run, 35 frames. One GET whose URI holds a URL-encoded default-nested ldap lookup, then the victim's own connections to the attacker's servers. |

The 35 other stock checks are the benign side for rule 77: `regression-before.txt` and `regression-after.txt` cover all 36.

## Lab captures (rung 3)

All made with cyberlab 1.2.0 on an isolated network with no route out: a client container and a real nginx 1.27 serving a static site on TCP port 80. The server executes nothing. Captured on the server side. The client opens every connection. Except for the scanner trace, the client is a raw-socket Python script that writes the exact request bytes, one connection per request.

| Label | Kind for rule 77 | Content |
|---|---|---|
| `lookups-10` | attack | 10 requests, 10 connections, 130 frames. One JNDI lookup per request; the callback host is in the reserved `.invalid` domain. The ten forms are the next table. |
| `benign-http` | benign | Ordinary browsing: 28 requests on 14 connections, 209 frames. Pages and assets over parallel keep-alive connections, gzip and chunked replies, one form POST, one binary download. |
| `other-nikto-scan` | must stay silent | The real Nikto scanner against the same server: 1918 requests, 4082 frames. Another rule's attack, no JNDI lookup. |
| `other-trojan-uris` | must stay silent | 5 GETs with URIs from a trojan URI list. 55 frames. |
| `other-long-user-agent` | must stay silent | 2 GETs with a User-Agent of 300 and about 1000 characters. 26 frames. |
| `other-eicar-upload` | must stay silent | The EICAR test file uploaded by POST, twice. 23 frames. |

To regenerate an equivalent: a cyberlab mission with one nginx target and one generator image holding a small raw-socket HTTP client and Nikto; send the ten requests below, a browsing session, and the other attacks; capture in the target's network namespace.

## EDITED (rung 4): one capture per request of `lookups-10`

| Label | TCP stream | Where | Lookup sent |
|---|---|---|---|
| `plain-ldap-ua` | 0 | User-Agent | `${jndi:ldap://…}` |
| `urlenc-ldap-uri` | 1 | URI query | the same, URL-encoded (`%24%7Bjndi%3Aldap%3A%2F%2F…%7D`) |
| `plain-rmi-ua` | 2 | User-Agent | `${jndi:rmi://…}` |
| `plain-dns-ua` | 3 | User-Agent | `${jndi:dns://…}` |
| `lower-nested-ua` | 4 | User-Agent | `${${lower:jndi}:${lower:ldap}://…}` |
| `default-nested-ua` | 5 | User-Agent | `${${::-j}${::-n}${::-d}${::-i}:${::-l}${::-d}${::-a}${::-p}://…}` |
| `lower-upper-nested-ua` | 6 | User-Agent | `${${lower:j}${upper:n}${lower:d}${upper:i}:${lower:l}d${lower:a}p://…}` |
| `env-default-ua` | 7 | User-Agent | `${j${env:DOESNOTEXIST:-}ndi:ldap://…}` |
| `urlenc-default-rmi-uri` | 8 | URI query | `${${::-j}ndi:rmi://…}`, URL-encoded |
| `plain-ldap-other-header` | 9 | `X-Api-Version` header | `${jndi:ldap://…}` |

Each is 13 frames (handshake, request, reply, close). Recipe (tshark 4.2.2), once per stream number N from 0 to 9:
`tshark -r <ten-lookup capture> -Y 'tcp.stream==N' -F pcap -w <output>`

## CRAFTED (rung 4)

Synthetic frames written with scapy 2.5.0 by `craft_traces.py` (run it in the container: `python3 craft_traces.py <output dir>`). Client 192.0.2.10, server 198.51.100.20, port 80. Each connection is a handshake, the request, a 200 reply and a close: 10 frames, or 12 when the request is sent in two segments.

| Label | Kind | Content |
|---|---|---|
| `old-list-16` | attack | 16 connections, 160 frames: one request per string of the original rule's list, in the User-Agent, written exactly as in the list. |
| `uri-no-user-agent` | attack | URL-encoded plain ldap lookup in the URI; the request has no User-Agent header. |
| `plain-ldaps-referer` | attack | `${jndi:ldaps://…}` in the Referer header. |
| `date-nested-ua` | attack | `${${date:'j'}${date:'n'}${date:'d'}${date:'i'}:ldap://…}` in the User-Agent. |
| `sys-default-mixed-case` | attack | `${${sys:foo:-J}Ndi:${env:bar:-l}DAP://…}` in the `X-Forwarded-For` header. |
| `split-two-segments` | attack (evasion) | Plain ldap lookup in the User-Agent; the request is cut after `${jn` and sent in two TCP segments. |
| `body-second-segment` | attack (evasion) | A POST: headers in the first segment, a JSON body with a plain ldap lookup in the second. |
| `benign-jndi-words` | benign | A GET with the word `jndi` in the path, `jndi:ldap` as a query value and in the Referer, URL-encoded `${user.name}` and `${jndi}` in the query, and a header with `${user.name}` and `${env:HOME}`. No JNDI lookup. |
| `benign-shell-vars` | benign | A POST whose JSON body holds `${HOME}`, `${PATH}`, `${sys:app.name:-shop}`, the text `JNDI:` and `jndi:off`. No JNDI lookup. |
| `benign-doc-download` | benign | A GET of a page that explains the attack: the reply body quotes a full `${jndi:ldap://…}` string. The request holds none. |
