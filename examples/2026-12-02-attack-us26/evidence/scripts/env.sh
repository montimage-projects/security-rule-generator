# Paths for the ATT&CK NetworkEnterprise-US26 harness. Override any of them in the environment.
# Defaults are the lg-remote layout used for the run in report.md.
: "${ATT_DATA:=$HOME/datasets/attack-us26/NetworkEnterprise-US26/attacks}"   # Attack_pcaps.csv, pcaps/, flows/
: "${ATT_EXP:=$HOME/experiments/attack-us26}"     # work dir: out/, et2/, et/, logs/, mmt-run/, score-parts/
: "${ATT_REPO:=$HOME/workspace/montimage-projects/security-rule-generator-attack-us26}"  # this repo (skills/ + bundle)
: "${ATT_BUNDLE:=$ATT_REPO/examples/2026-12-02-attack-us26}"
: "${MMT_SEC:=$HOME/workspace/montimage/mmt-security-tii}"   # mmt-security 1.2.20 build (read-only)
: "${MMT_DPI_LIB:=$HOME/mmt-latest/dpi/lib}"                 # MMT-DPI 1.10.3
: "${SNORT2_IMAGE:=attack-us26/snort2:2.9}"                   # Snort 2.9.20, Ubuntu 24.04 apt (snort2.Dockerfile)
export ATT_DATA ATT_EXP ATT_REPO ATT_BUNDLE MMT_SEC MMT_DPI_LIB SNORT2_IMAGE
