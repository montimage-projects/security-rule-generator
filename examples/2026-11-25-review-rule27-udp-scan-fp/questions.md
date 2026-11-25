# Questions and the answers taken

The run had no reporter to ask; each question took the recommended answer.

- Which deployment is audited? The fork's rule 27 at 1f4a603, the commit the deployment runs. The rule's `.so` in the deployed probe image embeds the sha256 of this XML.
- The 15-minute capture of the workstation never reached the rule's threshold (its Tailscale bursts held 3 distinct ports, the rule needs 4). How is the complaint reproduced? With edited traces built from that capture's own disco pings (real payloads and addresses, new timing and, for one trace, new ports), shaped like the field alerts: one path-discovery round over the ports the field alerts name. Tailscale itself was not touched to provoke a round.
- Fix the UDP traceroute false positive the triage flagged too? No. It is measured and left as it is (13 -> 13): one complaint, one fix. It is listed as the next step.
- Push or open a pull request? No. The bundle is committed on a local branch; publishing waits for an explicit confirmation.
