# Unattended questions (suricata-rule-generator 1.9.0, writer suricata-G3, 2026-12-05)

Each gate took the recommended answer; nobody was asked.

1. Variant, protocol and port? → The cleartext variant on the tool's default port: HTTP 9200 (extension baseURL), HTTP 80 and 8080 (Wget; the capture says TCP), FTP 21, SMB 445, LDAP 389/3268, DCERPC on TCP 135 plus a dynamic port for drsuapi. (accept)
2. Thresholds? → Skill-proposed, written in each rule's Thresholds line: 1092302 detection_filter 10 in 60 s by_src; 1092312 limit 1 per 300 s by_src; all others none. (accept)
3. Rule variables? → HOME_NET=[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16], EXTERNAL_NET=any, as in the committed #91 harness run_one.sh. Only 1092380/1092381 use them. (accept)
4. Open a PR? → No (PR: no; the task forbids git changes, pushes and PRs).
5. One cyberlab mission per rule? → One mission per capture family holding all its rules' traces (WORKAROUND: accept).
6. Repo sync before edits? → Skipped: the rules repo is a scratch directory on the DGX, not a git checkout (WORKAROUND: accept).
7. Step 7 register_test.sh / regression.sh? → Skipped for the same reason; replaced by the cross-rule matrix (all rules on all traces) and the combined lint (WORKAROUND: accept).
8. Default benign set (benign-noise)? → Not run: its fixed subnet was in use by another writer's lab; the per-lab benign traces and every other lab's traces serve as benign evidence (WORKAROUND: accept, reported under residual risks).
9. Feasibility for DCERPC over SMB pipes outside Suricata's list, authenticated DCERPC over TCP, FTP sessions starting with HELP/SITE, and LDAP (no parser)? → WORKAROUND: raw-byte rules with flowbits (1092360, 1092370, 1092371) or raw TCP (1092330-1092332, 1092390); accept.
10. Evidence where no runnable Windows endpoint or safe tool run exists (DCSync, qwinsta, PsExec, forced auth, EternalBlue, dsquery)? → Crafted (synthetic) traces through cyberlab craft, labelled so; accept per the task's evidence policy.
11. T1070.005? → No rule: TREE_DISCONNECT/LOGOFF carry no distinguishing field (accept).
