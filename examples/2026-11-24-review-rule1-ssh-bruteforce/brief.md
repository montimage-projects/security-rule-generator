# Request as received

> review and fix the rule 1, there are so many false positive: git over SSH triggers it

- One sentence, no capture, no alert sample, no engine version.
- Rule: upstream mmt-security rule 1, `rules/1.ssh.xml`, "Several attempts to connect via ssh (brute force attack)".
- Complaint type: false positive. Ordinary repeated ssh sessions (git over ssh) raise the brute-force alert.
- This bundle is a lab reproduction of the field case described in issue #48. It holds no field data.
