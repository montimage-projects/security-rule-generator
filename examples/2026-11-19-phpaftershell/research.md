# Research — phpAfterShell / CVE-2026-126714

## fetch_intel.py output (CVE-2026-126714, cve.org)
- "Partially overwritten session files can lead to remote code execution."
- Files session save handler writes updated session data into the existing file
  without clearing; an interrupted write leaves new-prefix + old-tail; leftover
  string bytes can be unserialized as objects → RCE with a gadget chain.
- Attacker influence vector named: "for example through session upload progress".
- CWE-367 TOCTOU / CWE-662; CVSS4 9.2 (AV:N AC:L AT:P PR:N UI:N).
- Affects PHP <8.2.36, 8.3.* <8.3.37, 8.4.* <8.4.28, 8.5.* <8.5.13.
- Advisory: https://github.com/php/php-src/security/advisories/GHSA-fm2m-fjf5-v3cp

## depthfirst writeup (https://depthfirst.com/research/phpaftershell)
- While PHP parses an unauthenticated multipart request (before the target
  script runs), the RFC1867 upload-progress callback opens, decodes, updates,
  serializes and rewrites the file-backed session.
- "A field named PHP_SESSION_UPLOAD_PROGRESS supplies a progress token. PHP then
  resolves the request's Session ID, initializes the Session module, and writes
  progress information before index.php executes its first line."
- "A request only needs to reach the Web SAPI as multipart/form-data with
  upload progress enabled." No upload endpoint or session_start() on that
  route required.
- Interruption primitive: worker dies inside buffered pwrite()/ftruncate()
  (OOM kill / timeout families) → session file = prefix(new)+tail(old).
- Follow-up: any later request that makes PHP read the session
  (session_start() on any route) deserializes the injected records → RCE.

## thehackernews.com (2026-11-19)
- Confirms affected/fixed versions; sessions in Redis/DB not affected;
  "where the feature is on, a multipart form upload that carries its field
  makes PHP write to the session before the app's own code runs".

## Network-observable indicators (each with source)
| # | Indicator | Source |
|---|-----------|--------|
| 1 | HTTP POST, Content-Type multipart/form-data | depthfirst, THN |
| 2 | Multipart body contains field name `PHP_SESSION_UPLOAD_PROGRESS` | depthfirst, CVE ("session upload progress") |
| 3 | Cookie `PHPSESSID=<sid>` (default session.name; attacker-picked) | depthfirst (resolves Session ID; default PHP config) |
| 4 | Direction client→server, to any PHP route; unauthenticated | depthfirst |
| 5 | (chain) repeated such POSTs to force rewrite+interrupt, then a normal request reusing the SID — NOT used (stage = trigger request) | depthfirst |

## Variants / obfuscations
- `PHP_SESSION_UPLOAD_PROGRESS` is the default `session.upload_progress.name`;
  fixed literal in default configs (ASSUMED default installs in scope).
- The field can sit anywhere in the multipart body (first or later parts).
- Any target URI, any port carrying HTTP; also works over HTTPS (not visible —
  limitation).
- Upload-progress POSTs usually also carry a file part, but the field alone
  triggers the session update.

## Evidence plan
- Attack pcap: none in repo (`check/pcap` has no php/upload-progress) →
  cyberlab lab: PHP-enabled web server + curl multipart POST with
  PHP_SESSION_UPLOAD_PROGRESS + PHPSESSID; capture `out/attack.pcap`,
  `out/benign.pcap` (plain multipart upload without the field + normal GET).
  Fallback (if lab BLOCKED): crafted pcap via scripts/craft_pcap.py, labelled
  `crafted`. Single-request condition needs no lab timing.
- Benign pcap (repo): check/pcap/http_1flow_p30.pcap (plain HTTP),
  check/pcap/http_mal.pcap (HTTP, unrelated mal UA) — must stay silent.

## Repo check
- `ls check/pcap`: no php/session/upload pcaps. Closest HTTP: above.
- `grep -il 'php|upload_progress|phpsessid' rules/*.xml`: no hits — new rule.
