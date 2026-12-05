. ~/experiments/attack-us26-b2/bin/env.sh; cd ~/experiments/attack-us26-b2/rulegen/mmt-G3; mkdir -p results
RB=pcap/realtools.benign.pcap
run(){ id=$1; name=$2; shift 2; mmt-test-rule --rule rules/$id.$name.xml --id $id "$@" > results/$id.txt 2>&1; echo "== $id exit $?"; grep -E "^(PASS|FAIL|NOTE|RESULT|SKIP|WARN)" results/$id.txt | grep -vE "^PASS (sanity|compile|info)" | head -12; }
run 360 dcsync_drsuapi_getncchanges --attack pcap/360.dcsync.attack.pcap --benign pcap/360.dcsync.benign.pcap --benign $RB
run 361 remote_session_enum_tsts --attack pcap/361.session_enum.attack.pcap --benign pcap/361.session_enum.benign.pcap --benign $RB
run 362 ntlm_capture_server_fixed_challenge --attack pcap/362.forced_auth.attack.pcap --benign pcap/362.forced_auth.benign.pcap --benign $RB
run 363 wget_executable_download --attack pcap/363.wget_exec.attack.pcap --benign pcap/363.wget_exec.benign.pcap --benign $RB
run 364 vsftpd_234_backdoor_user --attack pcap/364.vsftpd_backdoor.attack.pcap --benign pcap/364_365.ftp.benign.pcap --benign $RB
run 365 proftpd_modcopy_site_cpfr_cpto --attack pcap/365.proftpd_modcopy.attack.pcap --benign pcap/364_365.ftp.benign.pcap --benign $RB
run 366 smb1_eternalblue_nttrans_trans2_secondary --attack pcap/366.eternalblue.attack.pcap --benign pcap/366.eternalblue.benign.pcap --benign $RB
run 367 ldap_trusted_domain_query --attack pcap/367.ldap_trust.attack.pcap --benign pcap/367.ldap_trust.benign.pcap --benign $RB
run 368 psexec_psexesvc_smb --attack pcap/368_369.psexec.attack.pcap --benign pcap/368_369.psexec.benign.pcap --benign pcap/369.svc_create_renamed.attack.pcap --benign $RB
run 369 svcctl_remote_create_service --attack pcap/368_369.psexec.attack.pcap --attack pcap/369.svc_create_renamed.attack.pcap --benign pcap/368_369.psexec.benign.pcap --benign $RB
run 370 hydra_http_user_agent --attack pcap/370.hydra_ua.attack.pcap --benign pcap/370_371.http_login.benign.pcap --benign pcap/371.http_bruteforce_customua.attack.pcap --benign $RB
run 371 http_login_bruteforce_distinct_passwords --attack pcap/370.hydra_ua.attack.pcap --attack pcap/371.http_bruteforce_customua.attack.pcap --benign pcap/370_371.http_login.benign.pcap --benign $RB
