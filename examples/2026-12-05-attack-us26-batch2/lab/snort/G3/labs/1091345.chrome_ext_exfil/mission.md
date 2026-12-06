# Mission: Malicious Chrome extension posting browsing history to a remote server (crafted) and benign browser/extension HTTP
- Scope: crafted (synthetic) traces for Snort 3 rule(s) 1091345 (issue #91 batch 2, group G3, T1176.001)
- Consumer: snort-rule-generator (unattended): test_rule.sh --attack/--benign for sid(s) 1091345
- Protocol: HTTP/1.1 cleartext, attacker collector on TCP 9200 (Elasticsearch REST, as in the source) and ordinary web on 80
- Standards: T1176.001 Software Extensions: Browser Extensions and T1176 (attack.mitre.org, fetched 2026-12-05); no CVE
- Method: nigamaviral/Malicious-Browser-Extension extension/background.js (sendPostRequest: XHR POST, Authorization Basic, Content-Type application/json;charset=UTF-8; createRecord -> /user/data/<userid>; getHistory -> /history/data/ with "url":["<ms>:   <url>"]); a cross-origin POST from an extension background page carries Origin: chrome-extension://<id>; credentials replaced by a lab placeholder
- Traces: attack.pcap — createRecord POST and a history POST carrying visited search URLs (mode attack)
- Traces: benign.pcap — form POST with a web Origin, a search GET, an extension telemetry POST without page URLs, a JSON POST containing a URL from a web Origin (mode benign)
- Generator: crafted — single-message protocol markers (interface UUID, opnum, command, header field); no runnable benign implementation of the attack tool is used, and the evidence policy asks for inert traces; timing, rate and segmentation are not claimed
- Destination: labs/1091345.chrome_ext_exfil in the scratch rules repo ~/experiments/attack-us26-b2/rulegen/snort-G3/repo; copied to examples/2026-12-05-attack-us26-batch2/lab/snort/G3/
- Out of scope: working exploit payloads, shellcode, real credentials, encrypted SMB3 sessions

## Log
- 2026-12-05: snort-G3 issue #91 batch 2 → attack.pcap, benign.pcap
