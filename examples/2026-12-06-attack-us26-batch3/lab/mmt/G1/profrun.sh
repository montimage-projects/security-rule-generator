#!/bin/bash
. ~/experiments/attack-us26-b3/bin/env.sh
cd ~/experiments/attack-us26-b3/rulegen/mmt-G1
LA=$B3/labs/G1/samba-ad/out; LC=$B3/labs/G1/caldera-http/out; LM=$B3/rulegen/mmt-G1/lab-samba-ad/out
run(){ x=$1; id=$2; a=$3; shift 3; b=(); for f in "$@"; do b+=(--benign $f); done
  mmt-test-rule --rule rules/$x --id $id --attack $a "${b[@]}" --profiles rule-test > p$id.log 2>&1; echo "== $id"; grep -iE "profile|RESULT|^FAIL|^NOTE" p$id.log | cut -c1-220; }
run 380.smb_share_bulk_file_read.xml 380 $LA/smb-collection.pcap $LA/smb-collection-benign.pcap $LA/benign.pcap $LM/smb-files-benign.pcap
run 381.caldera_sandcat_http_beacon.xml 381 $LC/caldera-beacon.pcap $LC/http-browse.pcap
run 382.winreg_remote_registry_write.xml 382 $LA/winreg-modify.pcap $LA/winreg-query.pcap
run 382.winreg_remote_registry_write.xml 382 $LM/winreg-net-setvalue.pcap $LA/winreg-query.pcap
run 383.dcshadow_drsuapi_replica_add.xml 383 $LA/dcshadow.pcap $LA/benign.pcap
run 384.ldap_gpo_enumeration.xml 384 $LA/gpo-discovery.pcap $LM/gpo-base-benign.pcap $LA/benign.pcap
run 384.ldap_gpo_enumeration.xml 384 $LM/gpo-objcat.pcap $LM/gpo-base-benign.pcap
