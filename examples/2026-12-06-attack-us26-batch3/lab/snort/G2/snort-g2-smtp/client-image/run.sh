#!/bin/bash
# attack-us26-b3-g2 SMTP generator. Arg1=server host, Arg2=mode.
set -u
HOST="${1:-victim}"; MODE="${2:-benign-mail}"
sleep 3   # let tcpdump start
S() { swaks --server "$HOST" --timeout 25 "$@"; }
case "$MODE" in
  internal-phish)
    S --from mallory@lab.test --to alice@lab.test --ehlo ws-mallory.lab.test \
      --h-Subject "IT Security: verify your mailbox now" \
      --body "Your mailbox will be locked. Verify now: http://198.51.100.20/owa/login within 24 hours." ;;
  phish-attachment)
    S --from billing@supplier-invoices.test --to alice@lab.test --ehlo smtp.supplier-invoices.test \
      --h-Subject "Invoice 884213 past due" \
      --body "Please see the attached invoice for payment." \
      --attach-type application/vnd.ms-word.document.macroEnabled.12 \
      --attach-name invoice-884213.docm --attach @/lab/invoice-884213.docm ;;
  email-enum)
    python3 /lab/smtp_enum.py "$HOST" ;;
  email-bomb)
    n=0
    for i in $(seq 1 100); do
      if S --from "flood${i}@spam.test" --to alice@lab.test --ehlo bomber.spam.test \
           --h-Subject "YOU HAVE BEEN SUBSCRIBED #${i}" --body "mailbomb message ${i}" >/dev/null 2>&1; then
        n=$((n+1))
      fi
    done
    echo "email-bomb: delivered $n messages"
    [ "$n" -ge 50 ] || { echo "Error: too few messages delivered ($n)"; exit 1; } ;;
  benign-hard)   # snort-G2 hard negative: ordinary mail that looks like the attacks' surface
    S --from alice@lab.test --to bob@lab.test --ehlo ws-alice.lab.test \
      --h-Subject "Q3 report and wiki login" \
      --body "Hi Bob, the Q3 report is attached. Wiki login page: https://intranet.lab.test/wiki/login . Raw dashboard: http://10.10.0.5/reports/q3.html -- Alice" \
      --attach-type application/vnd.openxmlformats-officedocument.wordprocessingml.document \
      --attach-name q3-report.docx --attach @/lab/q3-report.docx \
      --attach-type application/pdf --attach-name minutes.pdf --attach @/lab/minutes.pdf
    S --from alice@lab.test --to bbo@lab.test --ehlo ws-alice.lab.test \
      --h-Subject "typo recipient" --body "mistyped address, rejected once" || true
    for i in 1 2 3 4 5; do
      S --from hr@lab.test --to bob@lab.test --ehlo ws-hr.lab.test \
        --h-Subject "Reminder ${i}/5: timesheets" --body "Please submit your timesheet. (${i})" >/dev/null 2>&1
    done ;;
  email-enum-long)   # snort-G2: longer RCPT enumeration (30 candidates) so the threshold is not fitted to 10
    python3 /lab/smtp_enum.py "$HOST" long ;;
  benign-mail)
    S --from alice@lab.test --to bob@lab.test --ehlo ws-alice.lab.test \
      --h-Subject "Lunch tomorrow?" \
      --body "Hi Bob, are you free for lunch tomorrow at noon? -- Alice" ;;
  *) echo "unknown mode $MODE" >&2; exit 2 ;;
esac
