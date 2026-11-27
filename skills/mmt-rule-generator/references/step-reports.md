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
| 0 Preflight | `Repo synced`, `Binaries`, `DPI header`, `Baseline regression`, `cyberlab (asm deps or local checkout)` |
| 1 Intake | `Brief confirmed`, `Authorizations recorded` |
| 2 Research | `Indicators cited`, `ATT&CK/CVE found or none found recorded`, `Existing rules searched`, `External traces searched`, `Evidence plan` |
| 3 Design | `Explanation given`, `Design approved` |
| 4 Feasibility | `Declared`, `Extracted`, `Verdict` |
| 5 Write | `Rule id free`, `XML written`, `Descriptions match conditions` |
| 6 Test | `Lab traces (cyberlab RESULT)`, `Compile+lint`, `Runtime`, `Detection`, `False positives`, `Iterations n/5`, `Existing-rule re-check`, `Comparison runs` |
| 7 Integrate | `check/ registered`, `New failures classified` |
| 8 Report | `Status line`, `Checks table`, `Results per trace`, `Existing-rule comparison`, `Decision` |
| 9 PR | `Staged paths only`, `PR URL` |

Each `√` must rest on an observed command result or file state (e.g. `Detection: √ 4 alerts on check/pcap/4.5.arp_spoof.pcap`). A check that was not run is `× UNTESTED`, never `√`. A search that found nothing is `√ none found — searched: <where>`, not `×`.
