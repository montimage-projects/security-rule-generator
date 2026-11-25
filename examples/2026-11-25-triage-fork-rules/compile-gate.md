# Compile gate (fork main @1f4a603, image mmt-rule-review-dev:local)
- Engine: `make compile_rule standalone` OK; `mmt_sec_standalone -h` rc=0.
- Default flags: 94/94 rules compile, rc=0, 0 warnings.
- Strict (`-Werror -Wall -Wextra`, unused-* and sign-compare off): 94/94 fail, but only on
  - `src/lib/mmt_utils.h:279` `static inline const size_t get_special_rules_for_thread(...)`: -Wignored-qualifiers in an ENGINE header every rule includes. Engine nit, not a rule defect.
  - 11 DICOM rules (200 208 209 216 219 220 221 224 226 227 228): `#is_exist(dicom.pdu_type) >= 0` is always true (is_exist expands to `x != 0`), so -Wbool-compare fires. It looks like the idiom that pulls an attribute into the event without constraining it; not a detection defect, but `>= 0` hides that intent.
