sleep 3
V=192.0.2.226
S(){ swaks --server $V --timeout 25 "$@" >/dev/null 2>&1; echo "swaks rc=$?"; }
S --from alice@lab.test --to bob@lab.test --ehlo ws-alice.lab.test --h-Subject "Team wiki" --body "Hi Bob, the notes are at http://intranet.lab.test/wiki/team-notes and the handbook at https://docs.lab.test/handbook.pdf. Alice"
printf '%%PDF-1.4 inert lab stand-in\n' > /tmp/report.pdf; printf 'PK inert lab stand-in\n' > /tmp/minutes.docx
S --from bob@lab.test --to alice@lab.test --ehlo ws-bob.lab.test --h-Subject "Minutes and report" --body "Minutes and the report attached." --attach-type application/pdf --attach-name report.pdf --attach @/tmp/report.pdf --attach-type application/vnd.openxmlformats-officedocument.wordprocessingml.document --attach-name minutes.docx --attach @/tmp/minutes.docx
S --from alice@lab.test --to bob@lab.test,hr@lab.test,bbo@lab.test --ehlo ws-alice.lab.test --h-Subject "Team update" --body "Short team update."
for i in $(seq 1 10); do S --from news$i@lab.test --to alice@lab.test --ehlo lists.lab.test --h-Subject "Daily digest $i" --body "Digest number $i"; done
S --from postmaster@lab.test --to bob@lab.test --ehlo mail2.lab.test --quit-after RCPT
S --from postmaster@lab.test --to hr@lab.test --ehlo mail2.lab.test --quit-after RCPT
