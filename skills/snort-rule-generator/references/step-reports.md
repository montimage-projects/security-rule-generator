# Step Completion Reports

Read once at Step 0. After each step print this block, with that step's checks:

```
◆ Step N — <name>
··································································
  <check>:   √ pass | × fail — reason | — context
  Result:    PASS | FAIL | PARTIAL
```

| Step | Checks |
|---|---|
| 0 Preflight | `Rules repo pinned`, `paths.env written`, `cyberlab (asm deps or local checkout)`, `Repo synced` (or the skip note), `Snort image (INFO line)`, `Baseline regression` |
| 1 Intake | `Brief confirmed`, `SID reserved`, `PR authorization recorded` |
| 2 Research | `Indicators cited`, `ATT&CK/CVE found or none found recorded`, `Existing rules searched`, `External traces searched`, `Lab plan` |
| 3 Design | `Explanation given`, `Design approved` |
| 4 Feasibility | `Lab traces (cyberlab RESULT)`, `Declared (buffers/module)`, `Seen (probe)`, `Verdict` |
| 5 Write | `SID free (next-sid --check before the first write)`, `Rule file written`, `msg matches the condition` |
| 6 Test | `Provenance`, `Lint`, `Runtime`, `Detection`, `False positives`, `Iterations n/5`, `Existing-rule re-check`, `Comparison runs` |
| 7 Integrate | `tests/ registered`, `New failures classified` |
| 8 Report | `Status line`, `Checks table`, `Results per trace`, `Existing-rule comparison`, `Decision` |
| 9 PR | `Staged paths only`, `PR URL` |

Each `√` must rest on an observed command result or file state (e.g. `Detection: √ 3 alerts for sid 1000001 on labs/1000001.ftp_bruteforce/out/attack.pcap`). A check that was not run is `× UNTESTED`, never `√`. A search that found nothing is `√ none found — searched: <where>`, not `×`.
