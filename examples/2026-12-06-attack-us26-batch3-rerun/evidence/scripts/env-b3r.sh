# attack-us26-b3 overrides for the pilot harness on the DGX (issue #91 batch-3 re-run).
export ATT_DATA=$HOME/datasets/attack-us26/NetworkEnterprise-US26/attacks
export ATT_REPO=$HOME/workspace/montimage-projects/srg-attack-us26-b3r      # b3 clone (d6b1d86 + batch-3 files synced from the Mac)
export MMT_SEC=$HOME/experiments/attack-us26-b3r/bin/mmt-shim            # mmt_shim.sh dir, MMT_IMAGE below
export MMT_IMAGE=us26-improve/mmt-plugins:dev
export MMT_DPI_LIB=/opt/mmt/dpi/lib
export SNORT2_IMAGE=attack-us26/snort2:2.9
export PATH=$HOME/experiments/attack-us26-b3r/harness/bin:$PATH            # capinfos shim
export ATT_EXP=$HOME/experiments/attack-us26-b3r/eval
export ATT_BUNDLE=$ATT_REPO/examples/2026-12-06-attack-us26-batch3-rerun
export FP_SUBSET_DIR=$ATT_REPO/examples/2026-12-02-attack-us26/evidence/fp-subset
