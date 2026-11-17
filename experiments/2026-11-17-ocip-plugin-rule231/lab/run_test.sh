#!/bin/bash
# test_rule.sh on one rule 231 file with the 8 attack and 5 benign pcaps. Usage: run_test.sh <rule.xml> [--valgrind]
R=/work/mmt-security-ocip; L=$R/check/lab/231.broadworks_oci_xxe/pcaps
rule=$1; shift
cd $R && MMT_SEC_REPO=$R /skill/scripts/test_rule.sh --rule "$rule" --id 231 \
  --attack $L/attack_v1_file_entity.pcap --attack $L/attack_v2_oob_param.pcap --attack $L/attack_v3_ext_dtd.pcap \
  --attack $L/attack_v4_public_ws.pcap --attack $L/attack_v4b_charref.pcap --attack $L/attack_v5_soap.pcap \
  --attack $L/attack_v6_utf16.pcap --attack $L/attack_v7_split.pcap \
  --benign $L/benign_ocip.pcap --benign $L/benign_soap.pcap --benign $L/benign_html_doctype.pcap \
  --benign $R/check/pcap/http_1flow_p30.pcap --benign $R/check/pcap/http_mal.pcap "$@"
