# attack-us26-b2 overrides for the pilot harness (examples/2026-12-02-attack-us26/evidence/scripts/env.sh) on the DGX.
export ATT_DATA=$HOME/datasets/attack-us26/NetworkEnterprise-US26/attacks
export ATT_EXP=$HOME/experiments/attack-us26-b2/repro
export ATT_REPO=$HOME/experiments/attack-us26-b2/harness/srg          # private clone of main f0f4c4d (outputs land in its bundle; git diff = comparison)
export ATT_BUNDLE=$ATT_REPO/examples/2026-12-02-attack-us26
export MMT_SEC=$HOME/experiments/attack-us26-b2/bin/mmt-sec           # Docker shim dir (attack-us26-b2/mmt:1.2.20)
export MMT_DPI_LIB=/opt/mmt/dpi/lib                                   # inside the image; unused by the shim
export SNORT2_IMAGE=attack-us26/snort2:2.9
export PATH=$HOME/experiments/attack-us26-b2/harness/bin:$PATH   # capinfos shim
