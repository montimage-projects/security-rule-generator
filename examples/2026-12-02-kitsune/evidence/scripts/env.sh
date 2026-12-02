# Paths for the Kitsune harness. Override any of them in the environment.
# Defaults are the lg-montimage layout used for the run in report.md.
: "${KIT_DATA:=$HOME/datasets/kitsune}"          # unzipped dataset (one dir per attack)
: "${KIT_EXP:=$HOME/experiments/kitsune}"        # work dir: out/, pkts/, logs/, mmt-run/
: "${KIT_REPO:=$HOME/workspace/montimage-projects/security-rule-generator-kitsune}"  # this repo (skills/ + bundle)
: "${KIT_BUNDLE:=$KIT_REPO/examples/2026-12-02-kitsune}"
: "${MMT_SEC:=$HOME/workspace/montimage/mmt-security-tii}"   # mmt-security build (read-only)
: "${MMT_DPI_LIB:=$HOME/mmt-latest/dpi/lib}"
export KIT_DATA KIT_EXP KIT_REPO KIT_BUNDLE MMT_SEC MMT_DPI_LIB
