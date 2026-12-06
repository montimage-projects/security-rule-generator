# Issue #91 batch 2 — DGX environment notes (2026-12-05)

## Host
- ssh alias: `dgx-spark-remote`
- `uname -a`: Linux dgx-spark 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 aarch64 aarch64 GNU/Linux
- Ubuntu 24.04.4 LTS, 20 cores, 119 GB RAM, Docker 29.2.1, Compose 5.0.2. Host python3 3.12.3 (stdlib only). No xmllint, tshark or capinfos on the host.
- Shared machine (vLLM and many unrelated containers). Everything created for this batch is labelled or named `attack-us26-b2` / `attack-us26`. Keep at most 6 parallel engine jobs.

## Dataset
- `~/datasets/attack-us26/NetworkEnterprise-US26.tar.gz` sha256 `dbcfafe29332185182c2585ab5d1a3b4e13467ecfbeda08592422e491eba87cb`: matches.
- `tar` printed "A lone zero block at 6067582". This is harmless: it exited 0 and `extract.done` was written.
- `attacks/pcaps/cic2018/` holds the 6 pilot pcapng files: T1046-…Discovery1, T1190-…HTTP1, T1203, T1210-…HTTP, T1498.001-…HTTP, T1498.001-…TCP. These are the only pcaps in the archive. The regenerated `captures.tsv` and `flows_profile.tsv` are byte-identical to the committed ones.
- Permissions: `chmod -R go-rwx ~/datasets/attack-us26` (owner montimage only).
  - **ACL exception:** `setfacl -m u:998:r` on the 6 pcapng files only.
  - `suricata.sh` runs the container as the image's `suricata` uid 998. Without this ACL, every Suricata replay of a dataset pcap fails with "Permission denied".
  - On the host, uid 998 is `systemd-network` (a nologin system account).
- **Gotcha:** the chmod only keeps out other uids. A writer working as `montimage` can still read the dataset. Blindness depends on writers not being given these paths, or on a separate account.

## Repo copies
- Writers' clone: `~/workspace/montimage-projects/srg-attack-us26-b2` = main `f0f4c4dba4180b89509ea57c2a74ddcbd35cd59c` (2026-12-05, "#98 Kitsune scoring …"). It is clean: nothing was written into it.
- Repro clone: `~/experiments/attack-us26-b2/harness/srg`, the same commit. The harness wrote its outputs into this clone's bundle, so `git diff` there is the comparison.
- cyberlab: `~/experiments/attack-us26-b2/cyberlab` = `123cef8eea8a8cb8838a56b11eabb6bb36f230c1` (2026-12-05 20:48).

## Engines (all arm64-native; `docker image inspect -f {{.Architecture}}` = arm64 for each)
| Engine | Image | Image id | Version as printed | How built |
|---|---|---|---|---|
| Snort 3 | `snort-rule-generator/snort:3.7.3.0` | 7a0cabd7a93c | 3.7.3.0 | `snort.sh image`: pinned alpine:3.22@sha256:4934…, `snort=3.7.3.0-r0 daq=3.0.19-r0`. Built on arm64 with no override. |
| Suricata 7 | `jasonish/suricata:7.0.17@sha256:6f915ca6…` | 0b51818c4e0a | 7.0.17 | `suricata.sh image` pulled the pinned digest (multi-arch index → arm64). No override. |
| Snort 2 | `attack-us26/snort2:2.9` | 38250d15e5f9 | 2.9.20 GRE (Build 82), libpcap 1.10.4; package 2.9.20-0+deb11u1ubuntu1 (same as pilot) | `docker build -f evidence/scripts/snort2.Dockerfile` (ubuntu:24.04 apt `snort`). |
| MMT | `attack-us26-b2/mmt:1.2.20` | 614da58b8547 | "MMT-Security version 1.2.20 (a78a4fd - Dec 5 2026 19:57:00) using DPI version 1.10.3 (6a0afb46)" | See below. |
| cyberlab tools | `cyberlab/tools:local` | 38d34b50f18b | TShark 4.2.5, tcpdump 4.99.4 | Already on the DGX (built 2026-12-02). `cyberlab doctor` accepts it. |

`snort.sh info`: `INFO image snort-rule-generator/snort:3.7.3.0 7a0cabd7a93c 3.7.3.0`
`suricata.sh info`: `INFO image jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51 0b51818c4e0a 7.0.17`

### MMT image `attack-us26-b2/mmt:1.2.20`
Built from `~/experiments/attack-us26-b2/mmt-image/Dockerfile`:
- **Base:** `ubuntu:24.04@sha256:9c7f200c…`, with gcc 13.3.0, libxml2-dev, libpcap-dev, libconfuse-dev and libxml2-utils.
- **MMT-DPI 1.10.3:** the release deb `mmt-dpi_1.10.3_6a0afb46_ubuntu-24.04_aarch64.deb` from github.com/Montimage/mmt-dpi v1.10.3. It was checked against the release SHA256SUMS before the build and installs to `/opt/mmt/dpi`.
- **mmt-security:** a git clone of Montimage/mmt-security checked out at `a78a4fd4a33a3c4e218c1c4c11e7e1e23b6c7dff` in `/opt/mmt-security`.
  - Build steps: `make gen_dpi`, then `make compile_rule rule_info standalone`. Headers were staged by hand into `/opt/mmt/security/include`.
  - No `make install` and no sample rules. `mmt_sec_standalone -l` in an empty dir prints "Found 0 rule".
- **`mmt_dpi.h`:** regenerated against the installed DPI (sha256 `f3366ea6…`). It differs from the pilot's lg-remote header only in the generation timestamp and the DPI build hash string: pilot DPI 1.10.3 build **fdaaed7b**, here the release build **6a0afb46**. All protocol and attribute ids are identical (9953 lines, 3 changed lines).

### MMT shim (MMT never runs on the host)
`~/experiments/attack-us26-b2/bin/mmt-sec/` stands in for an mmt-security checkout:
- `compile_rule`, `mmt_sec_standalone`, `rule_info` and `gen_dpi_header` are symlinks to `mmtx`.
  - `mmtx` runs the tool in `attack-us26-b2/mmt:1.2.20` with `--rm --init --network none --user $(id -u):$(id -g)` and the label `attack-us26-b2=mmt`.
  - It bind-mounts the cwd and the directory of every path argument at the same path. Absolute and relative paths therefore work unchanged.
  - `MMT_EXTRA_MOUNTS=dir1:dir2` adds more mounts.
- `check/pcap/*.pcap` is copied from the image, so test_rule.sh's sanity run is real.
- `src/dpi/mmt_dpi.h` is the image's header.
- `~/experiments/attack-us26-b2/bin/env.sh` exports `MMT_SEC_REPO`, `MMT_DPI_DIR=/opt/mmt/dpi`, `MMT_SEC`, `MMT_DPI_LIB`, `MMT_DPI_HEADER`, `CYBERLAB_DIR` and `SRG` (the writers' clone), and puts `bin/` on PATH.
- Wrappers: `mmt-test-rule` (= test_rule.sh with that env) and `dpi-lookup` (= dpi_lookup.py --header <image header>).
- **Proof:** `mmt-test-rule --rule mmt-rules/269.http_sqli.xml --id 269 --attack lab/mmt/pcap/269.http_sqli.attack.pcap --benign lab/mmt/pcap/269.http_sqli.benign.pcap` (run from the writers' clone, examples/2026-12-02-attack-us26):
  - sanity, compile (-Werror), lint, info, runtime, attack (14 alerts) and benign (0) all PASS → **RESULT PASS**.
  - These are the same 14 alerts as the pilot's lab/mmt/test-results.txt.

## Writer recipe (run on the DGX: `ssh dgx-spark-remote`)
```bash
. ~/experiments/attack-us26-b2/bin/env.sh      # MMT shim + CYBERLAB_DIR + SRG
cd $SRG                                        # writers' clone (or your own work dir)

# MMT (mmt-security XML)
mmt-test-rule --rule rules/<id>.<name>.xml --id <id> --attack <lab>/out/attack.pcap --benign <lab>/out/benign.pcap
dpi-lookup proto http          # or: dpi-lookup check <proto.attr> ... / dpi-lookup search <word>
#   equivalent long form: MMT_SEC_REPO=~/experiments/attack-us26-b2/bin/mmt-sec MMT_DPI_DIR=/opt/mmt/dpi \
#     skills/mmt-rule-generator/scripts/test_rule.sh --rule ... --id ...

# Snort 3
skills/snort-rule-generator/scripts/snort.sh info
skills/snort-rule-generator/scripts/test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid> --attack A.pcap --benign B.pcap
skills/snort-rule-generator/scripts/snort.sh replay --rules F.rules --pcap P --out DIR   # then: snort.sh count --alerts DIR/alert_json.txt [--sid N]

# Suricata 7
skills/suricata-rule-generator/scripts/suricata.sh info
skills/suricata-rule-generator/scripts/test_rule.sh --rule rules/<sid>.<name>.rules --sid <sid> --attack A.pcap --benign B.pcap
skills/suricata-rule-generator/scripts/suricata.sh replay --rules F.rules --pcap P --out DIR  # then: suricata.sh count --alerts DIR/eve.json [--sid N]

# cyberlab (lab traffic)
eval "$(skills/mmt-rule-generator/scripts/cyberlab_deps.sh acquire --session <id>)"   # -> CL=$CYBERLAB_DIR/skills/cyberlab/scripts (local checkout)
$CL/cyberlab doctor            # PASS docker 29.2.1 (linux/aarch64), PASS compose 5.0.2, PASS tools
$CL/cyberlab templates                                  # e.g. http-payloads, loic, hoic, ddos-multi-source, benign-noise ...
$CL/cyberlab new <lab> --from <template>; $CL/cyberlab run <lab> <mode>   # one run per mode in <lab>/expect.json (e.g. attack -> out/attack.pcap); CYBERLAB_TIMEOUT=600 for long generators
# (cyberlab run was not exercised in this setup; only doctor was)
```
Notes on the recipe:
- The Snort and Suricata `test_rule.sh` require a cyberlab `.provenance.json` and `verify.json` beside each `--attack`/`--benign` pcap.
- Use cyberlab traces, or replay other pcaps with `snort.sh replay` / `suricata.sh replay`.

## Gotchas
1. **Suricata uid 998 vs restricted files.** Any pcap that Suricata must read has to be readable by uid 998, for example `setfacl -m u:998:r <pcap>`, or o+r for lab traces. Snort 3, Snort 2 and the MMT shim run as your uid.
2. **The MMT shim does not support `--valgrind`:** valgrind would wrap the docker client.
   - xmllint is not on the host, so test_rule.sh skips its own xmllint step there.
   - The image does have xmllint: `docker run --rm -v $PWD:$PWD -w $PWD attack-us26-b2/mmt:1.2.20 xmllint --noout x.xml`.
3. **Never add `-t` or `-i` to a docker run in these shims.** `-i` swallowed the rest of a script piped to bash, and a tty adds \r to the output that test_rule.sh greps.
4. **The committed pilot `run_one.sh` is broken on main.**
   - Commit 096dbec (#128, after the pilot) changed snort.sh's replay line from `-k none` to `-k "$ck"`. run_one.sh's sed/grep therefore aborts with "snort.sh replay line not found" **for every ruleset** (the check runs before the `case`).
   - The repro used a copy, `~/experiments/attack-us26-b2/harness/scripts/run_one.sh`, with the 2-line fix in `harness/run_one.sh.diff`. This should be fixed upstream.
5. **`run_one.sh` races when lanes start together.** Every lane regenerates `.snort-att.sh` through the same `.snort-att.sh.tmp`. With 6 lanes started at once, the first job of et2-default and of et2-max (T1190) died with "replay line not found". Both jobs were re-run on their own afterwards. Either create `.snort-att.sh` once before `run_all.sh`, or start lanes after it exists.
6. **`prep.sh` needs `capinfos`.** The DGX host has none. `harness/bin/capinfos` runs it in `cyberlab/tools:local` (Wireshark 4.2.5), and `env-b2.sh` puts it on PATH.
7. **et_prep.sh writes the *live* ET `version.txt`** into ruleset.txt, which now says 11350.
   - The tarballs used are the pilot's own 11346 files, copied from lg-remote `~/experiments/attack-us26/{et2,et}/emerging.rules.tar.gz` to `~/experiments/attack-us26-b2/repro/{et2,et}/`.
   - sha256: 558906f4… (Snort 2.9) and 9edbdc58… (Suricata 7.0.17). Both are identical to the committed ruleset.txt.
   - et_prep.sh skips the download when these files exist. **The ruleset is ET Open 11346**, not 11350.
8. **Engine nondeterminism, not arm64:** see repro.md. Suricata runs 20 worker threads here, and threshold/detection_filter counts vary from run to run. Snort 2's stream5 makes pcre-only sid 2009954 fire once or twice per response from run to run.

## Pilot harness on the DGX
- Overrides: `~/experiments/attack-us26-b2/harness/env-b2.sh`. It sets `ATT_EXP=~/experiments/attack-us26-b2/repro`, `ATT_REPO=~/experiments/attack-us26-b2/harness/srg`, `MMT_SEC=~/experiments/attack-us26-b2/bin/mmt-sec`, `MMT_DPI_LIB=/opt/mmt/dpi/lib` and `SNORT2_IMAGE=attack-us26/snort2:2.9`, and adds the capinfos shim to PATH.
- Per-alert outputs (`repro/out/*/*/alerts.tsv.gz`, `tuples.tsv`, engine logs) carry dataset addresses. Fix applied: `chmod -R go-rwx ~/experiments/attack-us26-b2/repro`.
  - The top dir is 0700. Files written by Suricata are owned by uid 998 and could not be chmodded, but the 0700 parent blocks other users from reaching them.
  - The same-uid caveat as for the dataset applies.
- lg-remote was used only to copy the two ET 11346 tarballs and the pilot's mmt_dpi.h (for the header diff). Nothing ran there.
- Driver: `harness/repro.sh`, launched as `tmux new -d -s b2-repro "bash harness/repro.sh"`; `FROM=run_all` skips prep, et_prep and build_mmt.
  - It runs prep.sh → et_prep.sh → build_mmt.sh → `PAR=1 run_all.sh et2-default et2-max et-suricata snort suricata mmt` (6 lanes) → score_all.sh → table4.py → collect.sh.
  - Scripts come from `harness/scripts/`: a copy of the committed scripts with only the run_one.sh fix.
- Wall time with 6 lanes: about 15 min. The longest job was et2-max on the TCP flood: 702 s here, against 1361 s in the pilot's status file.
- Outputs:
  - `~/experiments/attack-us26-b2/repro/{detection,scores,captures}.csv|tsv`
  - `repro/out/<rs>/<pcap>/{counts.tsv,status,alerts.tsv.gz,…}` (alerts stay on the DGX)
  - the comparison: `git -C ~/experiments/attack-us26-b2/harness/srg diff`
