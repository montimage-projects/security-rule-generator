# Source me: . ~/experiments/attack-us26-b3r/bin/env.sh   (US26 batch-3 rerun with the improved skills, cyberlab and MMT plugins)
B=~/experiments/attack-us26-b3r/bin
export SRG=~/workspace/montimage-projects/srg-attack-us26-b3r
export MMT_IMAGE=us26-improve/mmt-plugins:dev           # MMT-Security 1.2.20 + MMT-DPI 1.10.3 + example plugins (smtp, tftp, snmp, dcerpc, ldap, dns_answers)
export MMT_SEC_REPO=$B/mmt-shim
export MMT_SEC=$MMT_SEC_REPO
export MMT_DPI_DIR=/opt/mmt/dpi
export MMT_DPI_LIB=/opt/mmt/dpi/lib
export MMT_DPI_HEADER=$MMT_SEC_REPO/src/dpi/mmt_dpi.h
export CYBERLAB_DIR=~/experiments/us26-improve/labs/cyberlab
export B3R=~/experiments/attack-us26-b3r
export PATH=$B:$PATH
unset B
