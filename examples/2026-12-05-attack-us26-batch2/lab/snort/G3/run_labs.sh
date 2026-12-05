set -u
. ~/experiments/attack-us26-b2/bin/env.sh; W=~/experiments/attack-us26-b2/rulegen/snort-G3; R=$W/repo; . $W/paths.env
export CYBERLAB_TIMEOUT=600
cd $R/labs
mkdir -p 1091325.wget_malicious_link/www/dl 1091325.wget_malicious_link/www/docs 1091325.wget_malicious_link/www/pkg
python3 - <<'PY'
import os
b='1091325.wget_malicious_link/www/'
open(b+'invoice_2026-12.exe','wb').write(b'MZ'+b'\0'*510)
open(b+'docs/statement.pdf.exe','wb').write(b'MZ'+b'\0'*510)
open(b+'dl/update','wb').write(b'\x7fELF\x02\x01\x01'+b'\0'*505)
open(b+'index.html','w').write('<html><body><a href="/pkg/tools-1.2.tar.gz">tools</a></body></html>\n')
open(b+'pkg/tools-1.2.tar.gz','wb').write(b'\x1f\x8b\x08\x00'+b'\0'*508)
open(b+'docs/manual.pdf','wb').write(b'%PDF-1.4\n%placeholder\n'+b'\0'*480)
PY
[ -d ftp-benign.proftpd ] || $CL/cyberlab new ftp-benign.proftpd --from ftp-bruteforce
[ -d benign-noise ] || $CL/cyberlab new benign-noise --from benign-noise
run(){ echo "=== $1 $2"; $CL/cyberlab run $1 $2 > $W/evidence/run-$1-$2.log 2>&1; echo "rc=$?"; tail -4 $W/evidence/run-$1-$2.log; }
run 1091325.wget_malicious_link attack; run 1091325.wget_malicious_link benign
run 1091330.hydra_http_form attack; run 1091330.hydra_http_form attack-basic; run 1091330.hydra_http_form attack-ua; run 1091330.hydra_http_form benign
run 1091335.ntlm_static_challenge attack-smb2; run 1091335.ntlm_static_challenge attack-smb1
run smb-benign.samba benign-smb2; run smb-benign.samba benign-smb1
run 1091340.ldap_trusted_domain attack; run 1091340.ldap_trusted_domain benign
run ftp-benign.proftpd benign; run ftp-benign.proftpd attack
for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp smb internet-scan tls-retry-reset-nat; do run benign-noise $s; done
echo ALLDONE