; INV-008: checked_status never upgrades the reported status. It is "COMPLETE" only when the
; reported status is COMPLETE, at least one check ran and no check has passed == False; "PARTIAL"
; only when the reported status is COMPLETE and some check failed; None otherwise.
; Checked with: z3 verification/INV-008.smt2 (expect "unsat").
;
; Model -> code (src/secrulegen/verify.py at the commit that adds this file):
;   status, n = len(checks), passed[i] ∈ {T, F, N(one)} . verify.py:217 checked_status(status, checks)
;   guard status != "COMPLETE" or not checks -> None ..... verify.py:219-220
;   any(check.passed is False) -> "PARTIAL" else COMPLETE  verify.py:221
; Scope: any number of checks (unbounded n, array-valued passed); statuses are an enumeration that
; includes every value RunResult.status takes plus "other".

(declare-datatypes () ((St COMPLETE PARTIAL BLOCKED NO_REPORT WAITING ERROR OTHER)))
(declare-datatypes () ((P T F N)))
(declare-datatypes () ((Out NONE OPARTIAL OCOMPLETE)))

(declare-const status St)
(declare-const n Int)
(declare-const passed (Array Int P))
(assert (>= n 0))

(define-fun anyFalse () Bool (exists ((i Int)) (and (<= 0 i) (< i n) (= (select passed i) F))))

; the code
(define-fun result () Out
  (ite (or (not (= status COMPLETE)) (= n 0)) NONE
       (ite anyFalse OPARTIAL OCOMPLETE)))

; the specification
(define-fun spec () Bool
  (and (=> (= result OCOMPLETE) (and (= status COMPLETE) (> n 0) (not anyFalse)))
       (=> (= result OPARTIAL) (and (= status COMPLETE) anyFalse))
       (= (= result NONE) (or (not (= status COMPLETE)) (= n 0)))))

(assert (not spec))
(check-sat)
