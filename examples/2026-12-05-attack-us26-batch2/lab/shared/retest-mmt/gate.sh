set -u
. ~/experiments/attack-us26-b2/bin/env.sh
W=~/experiments/attack-us26-b2/refresh/retest-mmt; cd $W; mkdir -p logs/gate
G3=~/experiments/attack-us26-b2/rulegen/mmt-G3; L=~/experiments/attack-us26-b2/refresh/labs
BN=$L/benign-noise/out
ls $L/samba-ad/out/profiles/*/ 2>&1 | head; ls $L/forced-auth/out/profiles/*/ | head -20
R1=rules/361.remote_session_enum_tsts.xml; R2=rules/362.ntlm_capture_server_fixed_challenge.xml
bnatt() { for s in win-keepalive tls-retry-reset browser-cdn-burst dns rdp internet-scan tls-retry-reset-nat; do echo --benign $BN/$s.pcap; done; }
mmt-test-rule --rule $R1 --id 361 --attack $G3/pcap/361.session_enum.attack.pcap --attack $G3/pcapng/361.session_enum.attack.pcapng --attack $L/samba-ad/out/qwinsta.pcap \
  --benign $G3/pcap/361.session_enum.benign.pcap --benign $G3/pcapng/361.session_enum.benign.pcapng --benign $G3/pcap/realtools.benign.pcap --benign $L/samba-ad/out/benign.pcap $(bnatt) > logs/gate/361.gate.log 2>&1; echo "361 gate rc=$?"
mmt-test-rule --rule $R2 --id 362 --attack $G3/pcap/362.forced_auth.attack.pcap --attack $G3/pcapng/362.forced_auth.attack.pcapng --attack $L/forced-auth/out/fixed-challenge.pcap --attack $L/forced-auth/out/fixed-challenge-smb1.pcap \
  --benign $G3/pcap/362.forced_auth.benign.pcap --benign $G3/pcapng/362.forced_auth.benign.pcapng --benign $G3/pcap/realtools.benign.pcap --benign $L/forced-auth/out/benign.pcap --benign $L/samba-ad/out/benign.pcap $(bnatt) > logs/gate/362.gate.log 2>&1; echo "362 gate rc=$?"
mmt-test-rule --rule $R1 --id 361 --attack $L/samba-ad/out/qwinsta.pcap --benign $L/samba-ad/out/benign.pcap --profiles rule-test > logs/gate/361.profiles.log 2>&1; echo "361 prof rc=$?"
mmt-test-rule --rule $R2 --id 362 --attack $L/forced-auth/out/fixed-challenge.pcap --attack $L/forced-auth/out/fixed-challenge-smb1.pcap --benign $L/forced-auth/out/benign.pcap --profiles rule-test > logs/gate/362.profiles.log 2>&1; echo "362 prof rc=$?"
mmt-test-rule --rule $R1 --id 361 --benign $BN/smb.pcap > logs/gate/361.info-smb.log 2>&1; echo "361 info smb rc=$?"
mmt-test-rule --rule $R2 --id 362 --benign $BN/smb.pcap --benign $L/forced-auth/out/random-challenge.pcap > logs/gate/362.info.log 2>&1; echo "362 info rc=$?"
for id in 361 362; do r=$(ls rules/$id.*.xml); args=(); for t in traces/*.pcap; do args+=(--benign "$t"); done
  mmt-test-rule --rule "$r" --id "$id" "${args[@]}" > logs/matrix/$id.rev2.log 2>&1; echo "$id matrix rc=$?"; done
