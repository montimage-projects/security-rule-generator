# Batch-2 evaluation: versions and provenance (issue #91, 2026-12-05; re-run 2026-12-06)

## 2026-12-06 re-evaluation (revised rules, new real-protocol traces)

The files in `crossfire/`, `fp/`, `pilot-pcaps/` and `replay/` now come from the **2026-12-06** re-run. `refresh-diff.md` compares them with the 2026-12-05 run. The host, engines, images, dataset, benign subset and checksum mode are the ones listed below, unchanged. The work dir was `~/experiments/attack-us26-b2/eval2` (0700), with scripts `scripts/reeval.sh` and `scripts/env-eval2.sh`.

- **Rules:** the current `rules/`, `rules-suricata/` and `mmt-rules/` (working tree on 2026-12-06). The revisions against 2026-12-05 are:
  - MMT 361 and 362 rev 2;
  - Snort 1091306 rev 2, with the flowbits helper 1091308 removed (53 rules loaded, was 54);
  - Suricata 1092371 rev 2, with the noalert helper 1092373 removed (60 rules loaded, was 61);
  - `mmt-rules/328`: a comment-only edit that was committed after the 2026-12-05 run.
- **Replay files:** made with the 2026-12-05 recipe, `cat rules/*.rules` and `cat rules-suricata/*.rules` in C-locale glob order.
  - `replay/snort.rules` sha256 `c32aa29ce0e0ffabaecd632f5ad6300b3527429950627fdb0f45c9633a99d778`.
  - `replay/suricata.rules` sha256 `b4683774ec26a7ce9fd8de84440ff177777769fdada85ce2a4de5e7807884236`.
  - The same hashes come out on the Mac (zsh, `LC_ALL=C`) and on the DGX.
  - After the re-run, Suricata sid 1092382 was added to `rules-suricata/1092381.…SMB1.rules` and `replay/suricata.rules` was rebuilt with the same recipe: sha256 `5ffa3943dd151125a657c546fd8a6eb59136d47ca48dfc2db16434f090aa2d03`, 61 rules loaded. The `crossfire/`, `fp/` and `pilot-pcaps/` files still come from the 60-rule file above. 1092382 was replayed alone (`../rulegen/suricata-refresh.md`, *Added rule 1092382*).
  - The recipe was checked first against HEAD: the rule lines of HEAD's `rules/` and `rules-suricata/` equal those of the 2026-12-05 replay files (sorted non-comment lines identical).
  - The 2026-12-05 files had different file names (`T….rules`, renamed to `<sid>.T….rules` before the commit) and three comment-only pointer files. Their byte hashes therefore cannot be rebuilt from HEAD.
- **`mmt-rules/*.xml`:** the sha256 of the `shasum -a 256 *.xml` list is `6f4610a0f1058011a391c5815ed1ce14ae60543c597e0dd19b041ebb5ff4eeaf`, the same on the Mac and the DGX. The 40 rules compile clean with `-Werror`.
  - The `.so` hashes (`crossfire/load/mmt_so.sha256`) all differ from 2026-12-05, unchanged rules included, because the build is not byte-reproducible.
- **Traces:** the cross-fire added the 28 real-protocol traces of `lab/shared/*/out/*.pcap` (`lab/shared/MANIFEST.tsv`), for 321 traces in all (264 batch-2 + 57 pilot). They are:
  - `samba-ad`: 7;
  - `forced-auth`: 9, of which 5 are the new private->outside `wan-*` modes (lab def sha256: `docker-compose.yml` f09b0768…, `expect.json` d16653a4…);
  - `loic`: 4;
  - `benign-noise`: 8.
  The 293 earlier traces gave identical packet counts in both runs.
- **Control run (`scripts/ctl.sh`):** the 2026-12-05 `suricata.rules` (sha256 `bfc8441f…`) replayed again on 2026-12-06 over the FP subset and the 6 dataset pcaps. It separates Suricata's run-to-run variance from the rule changes (see `refresh-diff.md`).
- **Bundle copy on the DGX:** the harness bundle (`harness/srg/examples/2026-12-05-attack-us26-batch2`) was re-synced from this checkout (`rules/`, `rules-suricata/`, `mmt-rules/` with `--delete`, `lab/` without). The old `T….rules` copies there were replaced by the `<sid>.T….rules` names.
- **Load:** Snort lint text rules 272 = 219 + 53; Suricata 60 loaded, 0 failed; MMT `mmt_sec_standalone -l` found 40 rules. No duplicate sid or flowbits error.

The sections below describe the 2026-12-05 run. Everything in them still applies to the re-run, except the rule hashes above.

Everything in `evidence/` was produced on the DGX (ssh alias `dgx-spark-remote`). No engine ran on macOS. Only aggregate files were copied back: per-sid counts, summaries and rule hashes. Pcaps, flow CSVs, alert tables (`alerts.tsv.gz`, `tuples.tsv`), engine logs and per-capture tables stay on the DGX (CC BY-NC-ND / CIC addresses).

## Host
- `uname -a`: Linux dgx-spark 6.17.0-1032-nvidia #32-Ubuntu SMP PREEMPT_DYNAMIC Wed Aug 19 17:40:46 UTC 2026 aarch64 GNU/Linux. Ubuntu 24.04.4 LTS, 20 cores. Docker 29.2.1.
- A shared host. Every container ran with `--rm`, and at most 6 engine processes ran at once (xargs -P 6, or 3 lanes x PAR=2). The three phases (cross-fire, dataset replays, FP replay) ran one after another.

## Engines (all arm64)
| Engine | Image | Image id | Version as printed |
|---|---|---|---|
| Snort 3 | `snort-rule-generator/snort:3.7.3.0` | sha256:7a0cabd7a93c5a6f… | 3.7.3.0 (`snort.sh info`) |
| Suricata 7 | `jasonish/suricata:7.0.17@sha256:6f915ca62512c9859e888648765515b73b209dfa8a03a65edf1607f17e11fa51` | 0b51818c4e0a | 7.0.17 (`suricata.sh info`) |
| MMT | `attack-us26-b2/mmt:1.2.20` | sha256:614da58b8547a93b… | MMT-Security version 1.2.20 (a78a4fd - Dec 5 2026 19:57:00) using DPI version 1.10.3 (6a0afb46) |

The MMT image runs through the Docker shim `~/experiments/attack-us26-b2/bin/mmt-sec` (`--network none`, caller's uid). Its `/opt/mmt-security/mmt-security.conf` has `input.max_message_size 32824`, the same value as the pilot build. See `fp/README.md` for the sensitivity run with 262144.

## Harness
- Harness clone on the DGX: `~/experiments/attack-us26-b2/harness/srg` = main `f0f4c4dba4180b89509ea57c2a74ddcbd35cd59c` (2026-12-05, "#98 Kitsune scoring …"). Its skills' `snort.sh` and `suricata.sh` are the ones used.
- The batch-2 bundle was copied into that clone (rsync from this Mac checkout) as `examples/2026-12-05-attack-us26-batch2/`, and the harness ran against it (`ATT_BUNDLE`). Work dir: `ATT_EXP=~/experiments/attack-us26-b2/eval`.
- Pilot scripts: `examples/2026-12-02-attack-us26/evidence/scripts/`. They were used unchanged except for the three adaptations below (copies and drivers in `scripts/`).
- **Checksum mode: none (`-k none`) for every Snort 3 and Suricata replay.** This covers lab traces, dataset pcaps and the benign subset. In this checkout `snort.sh replay` and `suricata.sh replay` default to `--checksum none`. The pilot's `snort.sh` had `-k none` hard-coded, and the pilot's Suricata replays used the same `suricata.sh` default. The FP subset therefore ran with the pilot's checksum setting. MMT has no checksum option.
- Our Suricata rules were replayed without `--var` (HOME_NET=EXTERNAL_NET=any), and our Snort rules with the stock `snort.lua` variables, as in the pilot.

### Diffs against the pilot scripts
1. `run_one.sh`: the 2-line fix from the arm64 repro. Since #128, `snort.sh` writes `-k "$ck"`, and the committed sed/grep looked for `-k none`.
2. `fp_run.sh`: `mmt-run` is a real directory with copies of the compiled `.so`, not a symlink. The MMT Docker shim mounts the realpath of the cwd but runs with `-w "$PWD"`. et/et2 links are made only if they exist, and the rule hash no longer lists the ET files, which this run does not have.
3. `fp_score.py`: `BUNDLE` comes from `$ATT_BUNDLE`, because the script runs from `harness/scripts-b2`, not from `bundle/evidence/scripts`. The fp-subset manifests come from `$FP_SUBSET_DIR` (the pilot bundle's `evidence/fp-subset`). It was run with `--rulesets snort,suricata,mmt --detection /nonexistent`, so the TP, FTTAR and GM columns stay empty (see `fp/README.md`).

```diff
--- /home/montimage/experiments/attack-us26-b2/harness/srg/examples/2026-12-02-attack-us26/evidence/scripts/run_one.sh	2026-12-05 20:54:08.033560019 +0100
+++ /home/montimage/experiments/attack-us26-b2/harness/scripts/run_one.sh	2026-12-05 21:07:07.220902151 +0100
@@ -27,9 +27,9 @@
 # the script finds its Dockerfile relative to itself.
 SNORT="$SK/snort-rule-generator/scripts/.snort-att.sh"
 if [ ! -x "$SNORT" ] || [ "$SK/snort-rule-generator/scripts/snort.sh" -nt "$SNORT" ]; then
-  sed 's/ -k none -s 65535 -A alert_json / -k none -y -U -s 65535 -A alert_json /' \
+  sed 's/ -k "$ck" -s 65535 -A alert_json / -k "$ck" -y -U -s 65535 -A alert_json /' \
     "$SK/snort-rule-generator/scripts/snort.sh" > "$SNORT.tmp"
-  grep -q -- '-k none -y -U' "$SNORT.tmp" || { echo "snort.sh replay line not found" >&2; exit 1; }
+  grep -q -- '-k "$ck" -y -U' "$SNORT.tmp" || { echo "snort.sh replay line not found" >&2; exit 1; }
   chmod +x "$SNORT.tmp"; mv "$SNORT.tmp" "$SNORT"
 fi
 

--- scripts/fp_run.sh	2026-12-05 20:54:08.033560019 +0100
+++ scripts-b2/fp_run.sh	2026-12-05 22:57:43.465006682 +0100
@@ -19,12 +19,14 @@
 FP_EXP="${FP_EXP:-$ATT_EXP/fp}"
 sets=("$@"); [ ${#sets[@]} -gt 0 ] || sets=(et2-max et2-default et-suricata snort suricata mmt)
 mkdir -p "$FP_EXP/logs" "$FP_EXP/out"
-for d in et et2 mmt-run; do ln -sfn "$(readlink -f "$ATT_EXP/$d")" "$FP_EXP/$d"; done
+for d in et et2; do [ -e "$ATT_EXP/$d" ] && ln -sfn "$(readlink -f "$ATT_EXP/$d")" "$FP_EXP/$d"; done
+# b2: the MMT Docker shim bind-mounts the realpath of the cwd but runs with -w "$PWD", so mmt-run must be a
+# real directory, not a symlink: copy the compiled rules (both copies are hashed below)
+rm -rf "$FP_EXP/mmt-run"; mkdir -p "$FP_EXP/mmt-run/rules"; cp -p "$ATT_EXP"/mmt-run/rules/*.so "$FP_EXP/mmt-run/rules/"
 # provenance: the rules each ruleset replayed (hashes only); re-checked at the end, since the
 # rules are read live from the bundle and must not change during the run
 rulehash() { sha256sum "$ATT_BUNDLE/evidence/replay/snort.rules" "$ATT_BUNDLE/evidence/replay/suricata.rules" \
-    "$ATT_BUNDLE"/mmt-rules/*.xml "$ATT_EXP"/mmt-run/rules/*.so \
-    "$ATT_EXP/et2/conf/et2-default.rules" "$ATT_EXP/et2/conf/et2-max.rules" "$ATT_EXP/et/enabled.rules" 2>&1 \
+    "$ATT_BUNDLE"/mmt-rules/*.xml "$ATT_EXP"/mmt-run/rules/*.so "$FP_EXP"/mmt-run/rules/*.so 2>&1 \
     | sed "s#$HOME#~#"; }
 rulehash > "$FP_EXP/rules.sha256"
 # jobs: biggest capture first, all rulesets of one capture next to each other (mixes heavy and light engines)

--- scripts/fp_score.py	2026-12-05 20:54:08.033560019 +0100
+++ scripts-b2/fp_score.py	2026-12-05 22:57:43.465091914 +0100
@@ -49,7 +49,8 @@
 FP_EXP = os.environ.get("FP_EXP", f"{ATT_EXP}/fp")
 FP_WORK = os.environ.get("FP_WORK", os.path.expanduser("~/datasets/cic-ids2018-benign/wed-14-02/work"))
 HERE = os.path.dirname(os.path.abspath(__file__))
-BUNDLE = os.path.dirname(os.path.dirname(HERE))
+BUNDLE = os.environ.get("ATT_BUNDLE") or os.path.dirname(os.path.dirname(HERE))   # b2: batch-2 bundle from env
+FP_SUBSET = os.environ.get("FP_SUBSET_DIR", f"{BUNDLE}/evidence/fp-subset")   # b2: manifests of the pilot bundle
 UNI, BI, PAPER = 4259831, 2230228, 78694206
 TOL = 0.001
 ENGINE = {"snort": "Snort 3.7.3.0", "suricata": "Suricata 7.0.17", "mmt": "MMT-Security 1.2.20",
@@ -93,7 +94,7 @@
     return ef, msg
 
 def repaired_set():
-    d = f"{BUNDLE}/evidence/fp-subset"
+    d = FP_SUBSET
     rd = lambda f: {l.split()[1]: l.split()[0] for l in open(f"{d}/{f}") if l.strip()}
     a, r = rd("SHA256SUMS.archive"), rd("SHA256SUMS.repaired")
     return {n[:-5] for n in r if a.get(n) != r[n]}
```

## Rules evaluated (hashes)
- `replay/snort.rules` sha256 `e3253ffc0a9e9006f8e7769c11a39189363bb1e44e80c4b3f2cbe2a83d095811`. This is `rules/*.rules` concatenated in the DGX's glob order (C locale). A macOS zsh glob orders two files differently (sha256 d7668bec…), but the sorted lines are identical.
- `replay/suricata.rules` sha256 `bfc8441fa6f91410094e46510ccf16b31fa283b21e30eb1783c698859913e15b` (`rules-suricata/*.rules`; same note on order).
- `mmt-rules/*.xml`: the sha256 of the `shasum` list is `9d206501889fab7812a936e3c1393951c742296225c78c25269d3cfa2c430b46` on both the Mac and the DGX. The compiled `.so` hashes are in `crossfire/load/mmt_so.sha256`.
- `fp/rules.sha256`: the hashes recorded by `fp_run.sh` before the FP run. The run ended with `rules_changed_during_run=0`.

## Data
- Dataset pcaps: `~/datasets/attack-us26` (NetworkEnterprise-US26.tar.gz sha256 dbcfafe2…; see the setup notes). The 6 pilot pcaps and `captures.tsv` were reused from the arm64 repro. Permissions were restored to 0700 for this evaluation.
- Benign subset: copied from lg-remote (`~/datasets/cic-ids2018-benign/wed-14-02/`, where the pilot ran) to the same path on the DGX with rsync. Checks:
  - 204 pcaps, 20,992,237,407 bytes, the README's repaired size;
  - sha256 of all 204 = the pilot bundle's `evidence/fp-subset/SHA256SUMS.repaired` (HASHES_MATCH);
  - packet tables: 204 `work/*.pcap.tsv.gz`, 39,757,992 rows. fp_score.py recounted the denominators as 4,259,831 one-way and 2,230,228 two-way, equal to the README (`fp/denominators.csv`).
