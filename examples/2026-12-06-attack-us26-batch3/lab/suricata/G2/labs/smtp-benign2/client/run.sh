#!/bin/bash
# suricata-G2 benign look-alike SMTP generator (swaks, real tool). Arg1=server, Arg2=mode.
set -u
HOST="${1:-victim}"; MODE="${2:-benign-lookalike}"
sleep 3
S() { swaks --server "$HOST" --timeout 25 "$@"; }
printf '%%PDF-1.4\n%% INERT benign lab document\n%%%%EOF\n' > /tmp/q3-report.pdf
printf 'PK\003\004 benign lab docx stand-in\n' > /tmp/meeting-minutes.docx
printf 'PK\003\004 benign lab xlsx stand-in\n' > /tmp/timesheet.xlsx
case "$MODE" in
  benign-lookalike)
    # 1. ordinary mail with links, one to a login page on a named intranet host, and a PDF attachment
    S --from alice@lab.test --to bob@lab.test --ehlo ws-alice.lab.test --h-Subject "Q3 report and timesheets" \
      --body "Hi Bob, the Q3 report is attached. Please log your hours at https://portal.lab.test/login?next=/timesheets and see http://wiki.lab.test/holidays/2026 for the schedule. Thanks, Alice" \
      --attach-type application/pdf --attach-name q3-report.pdf --attach @/tmp/q3-report.pdf
    # 2. DOCX and XLSX attachments (no macros)
    S --from bob@lab.test --to hr@lab.test --ehlo ws-bob.lab.test --h-Subject "Minutes and timesheet" \
      --body "Minutes and my timesheet attached." \
      --attach-type application/vnd.openxmlformats-officedocument.wordprocessingml.document --attach-name meeting-minutes.docx --attach @/tmp/meeting-minutes.docx \
      --attach-type application/vnd.openxmlformats-officedocument.spreadsheetml.sheet --attach-name timesheet.xlsx --attach @/tmp/timesheet.xlsx
    # 3. one mistyped recipient (one 550 5.1.1 bounce) among valid ones
    S --from hr@lab.test --to alice@lab.test,bobb@lab.test,bob@lab.test --ehlo ws-hr.lab.test --h-Subject "All-hands Friday" \
      --body "Reminder: all-hands on Friday at 10:00." || true
    # 4. a small burst of 5 ordinary notifications (below any flood threshold)
    for i in 1 2 3 4 5; do
      S --from noreply@lab.test --to alice@lab.test --ehlo ci.lab.test --h-Subject "Build #$i passed" --body "Build $i passed." >/dev/null
    done ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
echo "mode $MODE done"
