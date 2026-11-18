#!/bin/bash
# Run a command inside the mmt-rulegen-dev container (e2e-broadworks)
B=/Users/montimage/.cache/mmt-rule-generator/e2e-v160-broadworks-20261118
exec docker run --rm --name "e2e-broadworks-$(date +%s%N | tail -c 8)" \
  -v $B/work:$B/work -v $B/skill/mmt-rule-generator:$B/skill/mmt-rule-generator \
  -e MMT_SEC_REPO=$B/work/mmt-security -e WORK=$B/work -e S=$B/skill/mmt-rule-generator/scripts \
  -w $B/work/mmt-security mmt-rulegen-dev:local bash -c "$*"
