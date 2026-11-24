# Brief — review of rule 77

Request as received (2026-11-24):

> rule 77 missed an attack: a plain ${jndi:ldap://...} lookup in the User-Agent was not detected. Only obfuscated forms raise an alert; lookups in other request headers are missed as well.

- Rule: property 77, `rules/77.log4shell_attack.xml`, upstream mmt-security v1.2.20.
- Type: false negative. No capture, no alert sample and no configuration came with the request.
- `feedback.json` was built from the first sentence with `validate_feedback.py --from-text`; the second sentence and the environment were added by hand and the file was validated again.
- This is a lab reproduction, not field data. It is not one of the field cases listed in issue #48; it is included so that the false-negative path has a full run.
