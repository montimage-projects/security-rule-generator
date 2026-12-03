# Paths for the CIC-IDS2017 Thursday harness (issue #90). Override any of them in the environment.
# Defaults are the lg-remote layout used for the run in report.md. Nothing here runs on macOS.
: "${CIC_DATA:=$HOME/datasets/cic-ids2017}"                       # pcap/Thursday-WorkingHours.pcap, GeneratedLabelledFlows.zip
: "${CIC_CNS:=$HOME/datasets/cic-ids2017-cns2022/CICIDS2017_improved.zip}"   # Liu et al. CNS2022 (thursday.csv)
: "${CIC_PCAP:=$CIC_DATA/pcap/Thursday-WorkingHours.pcap}"
: "${CIC_EXP:=$HOME/experiments/cic-ids2017}"                     # work dir: labels/, out/, et/, s3/, et2/, logs/, mmt-run/
: "${CIC_REPO:=$CIC_EXP/repo}"                                     # rsync copy of the checkout (skills/ + bundle)
: "${CIC_BUNDLE:=$CIC_REPO/examples/2026-12-03-cic-ids2017}"
: "${MMT_SEC:=$HOME/workspace/montimage/mmt-security-tii}"        # mmt-security 1.2.20 build (read-only)
: "${MMT_DPI_LIB:=$HOME/mmt-latest/dpi/lib}"                      # MMT-DPI 1.10.3
: "${SNORT2_IMAGE:=attack-us26/snort2:2.9}"                        # Snort 2.9.20 (Ubuntu 24.04 apt), from the US26 bundle
: "${CIC_HOME_NET:=192.168.10.0/24}"                               # victim LAN; 172.16.0.1 (firewall inside, NAT) stays external
export CIC_DATA CIC_CNS CIC_PCAP CIC_EXP CIC_REPO CIC_BUNDLE MMT_SEC MMT_DPI_LIB SNORT2_IMAGE CIC_HOME_NET
