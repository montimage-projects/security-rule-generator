# Unattended questions (recommended answer applied)

Step 1 answers came from the user (variant, protocol, intent ATTACK, single request, ID 230, PR no, Issue no). No open Step 1 question.

## Q1 (Step 2) — Research subagents stopped by API safeguards
The first Step 2 research subagent was stopped by API cyber safeguards (request id req_011ChA5GQenMi5t9mVD8dyHJ);
the second (a00e547f2b8364834) reported its response was stopped partway before recording the Synacktiv
request detail, cause not stated. The bypass-specific request marker is therefore **unverified — not obtained**.
**Recommended:** do not retry; source only the endpoint identity from Danfoss public integration documentation;
cap the status at PARTIAL with bypass discrimination UNTESTED. (Applied.)

## Q2 (Step 2) — CVE-2025-41450 does not describe the XML API bypass
The fetched cve.org record covers AK-SM 8xxA < 4.2 (web-report info disclosure, CWE-305), not the XML API nor
AK-SM 800 / AK-SC 255/355 (Synacktiv 2023, no CVE).
**Recommended:** keep the rule's scope as the user stated it, but cite the CVE in the header as
"user-supplied; record covers AK-SM 8xxA only" and name the Synacktiv advisory as the source of the EOL-model issue. (Applied.)

## Q3 (Step 3) — Discriminate bypass from authenticated clients?
The bypass-specific marker is unverified (Q1). A "no credential attribute and no AKSM-Auth header" condition is
inferred, not sourced as the bypass marker, and needs headers + body reassembled (often in different TCP segments).
**Recommended:** detect every HTTP POST to the documented XML endpoint (path ends with `/xml.cgi`, case-insensitive,
percent-decoded); list authenticated BMS clients as a known false positive with an IP allow-list deployment note. (Applied.)

## Q4 (Step 3) — Method scope
Docs say "Requests are made via the POST command." **Recommended:** POST only; GET to xml.cgi left as a documented
false-negative risk. (Applied.)

## Q5 (Step 7) — Register the benign lab pcap?
`add_check.sh` refuses a pcap with 0 alerts for the rule. Existing benign pcaps (http_1flow_p30, http_mal) are
registered with an empty expect file. **Recommended:** register `check/pcap/230.danfoss_xml_api_benign.pcap` with the
expect file produced by `mmt_sec_standalone` over all rules (0 lines), verified by `make _check.230.danfoss_xml_api_benign => OK`,
so a future loosening of rule 230 fails the suite. (Applied.)
