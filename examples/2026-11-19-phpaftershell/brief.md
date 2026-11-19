# Brief — phpAfterShell (CVE-2026-126714)

Input: https://x.com/intcyberdigest/status/2123424033106514077
Attack: phpAfterShell — CVE-2026-126714 (CVSS 9.2), disclosed 2026-11-19 by depthfirst.
Bypasses the Oct-2026 "PHP2Shell" fix. Unauthenticated multipart POST with a
`PHP_SESSION_UPLOAD_PROGRESS` field forces PHP's RFC1867 upload-progress
callback to rewrite the file-backed session; interrupting the pwrite/ftruncate
(oom-kill / worker death) splices attacker-controlled bytes into the session
file; a later session_start() deserializes injected objects → RCE.
Affects PHP 8.2 <8.2.36, 8.3 <8.3.37, 8.4 <8.4.28, 8.5 <8.5.13.

ID: 230
Intent: ATTACK (user-confirmed)
Stage: trigger request — multipart POST containing `PHP_SESSION_UPLOAD_PROGRESS`
(+ PHPSESSID cookie), the required and network-observable precondition (user-confirmed)
Thresholds: none — single request suffices (ASSUMED, per chosen stage)
Protocol/port: HTTP (any TCP port carrying HTTP; typically 80/8080)
DPI: test on latest MMT-DPI 1.10.3 (user-confirmed) → image mmt-rulegen-dev:1.10.3
Repo under test: $WORK/mmt-security (clone of local checkout, origin=Montimage/mmt-security)
Lab: available via on-disk cyberlab checkout (asm v2.7.0 lacks `deps`; used
/Users/montimage/workspace/montimage/mmt/cyberlab/.agents/skills/cyberlab/scripts directly)
PR: no
Issue: no
macOS: all build/test inside Docker (workspace rule)
