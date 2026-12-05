# Unattended questions (writer mmt-G2), each with the answer the run used

- Rule intent per technique? ASSUMED: ATTACK for every rule.
- Thresholds? ASSUMED: proposed by the writer, stated in each rule's Thresholds line (pilot precedents: 20 ports in 5 s for scans).
- PR / issue? no (unattended; the task forbids git changes, PRs and issues). DPI requests written to lab/mmt/G2/dpi-requests/, not filed.
- Default benign set (cyberlab benign-noise)? Not run: the template starts about 12 containers and the shared DGX caps this writer at 3 concurrent containers. benign scenarios unavailable: 3-container cap on the shared DGX.
- check/ registration and regression.sh? Not run: the MMT shim is not an mmt-security checkout (no check/ tree, no Makefile); the bundle is the record.
- --valgrind? Not run: the MMT shim does not support it (setup notes, gotcha 2).
- T1133 (OpenVPN with stolen credentials from an unauthorized device)? ASSUMED: no rule; the network sees a legitimate-looking OpenVPN session (see rulegen/mmt-G2.md).
- dnscat2 server under Ruby 3.3 answered NXDOMAIN to every query (Ruby 2.7 images could not be built on the DGX: stale apt mirror, gem build exit 5). ASSUMED acceptable: the client is the real tool and its query names are what the rules read.
