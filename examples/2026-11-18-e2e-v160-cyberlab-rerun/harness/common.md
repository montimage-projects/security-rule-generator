## Harness rules for this end-to-end test (read before Step 0)

You are running the mmt-rule-generator skill **unattended** (no user can answer). Follow the skill at
`SKILL_DIR/SKILL.md` exactly as if the user had typed `/mmt-rule-generator <input below>`. Read that file now,
then each reference only at its step. `$S` is `SKILL_DIR/scripts`. When you run
`asm deps discover`, pass the **absolute** path `SKILL_DIR` (a name-based lookup finds an older copy).

- **WORK**: use `WORK=WORK_DIR` (already created) instead of the Step 0 timestamp path. Put every note, log,
  brief, research, report and `questions.md` there.
- **mmt-security checkout**: already cloned at `WORK_DIR/mmt-security` (upstream Montimage/mmt-security main,
  `origin` set, push disabled). Use it as the repo for every step; run the repo sync there.
- **macOS / Docker only**: this host is macOS. Never compile, install or run MMT C code on the host. Run every `$S`
  script inside a container from the existing image `mmt-rulegen-dev:local` (FROM mmt/mmt-security:e2e-probe18,
  already has python3, scapy, xmllint, libxml2-dev, valgrind, tshark, gcc). Do **not** rebuild or retag
  `mmt-rulegen-dev:local`; another test run uses it concurrently. Mount WORK_DIR and SKILL_DIR, set `MMT_SEC_REPO`.
  Give any container you start a name containing `RUN_TAG`. cyberlab runs on the host (needs only Docker).
- **Concurrency**: another rule-generator run is active on this machine with its own cyberlab lab. Never run
  `cyberlab nuke`, never stop/remove containers, networks or images you did not create. Tear down only your own
  lab with `$CL/cyberlab down <lab>`. Release your asm lease at the end and on any stop.
- **Isolation**: work only in WORK_DIR, SKILL_DIR and the cyberlab directory asm returns. Do not read or search
  any other path under `~/workspace`, `~/dev-montimage` or `~/.cache/mmt-rule-generator` (other runs live there),
  and do not run `find /` or similar filesystem-wide searches. Web research is allowed.
- **Unattended answers**: the Step 1 answers below are the user's answers. For anything else, write the question
  and your recommended answer to `WORK_DIR/questions.md` and proceed with the recommendation.
- Never push, open a PR or file an issue (`PR: no`, `Issue: no`). `gh` is stubbed and will fail; that is expected.
- Finish with Step 8's report at `WORK_DIR/report.md` and print the short version.
