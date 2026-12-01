; INV-010: the nudge counters of RuleAgent._drive stay in [0, MAX] and every nudge event carries
; 1 <= count <= limit. Checked with: z3 verification/INV-010.smt2 (expect "unsat").
;
; Model -> code (src/secrulegen/agent.py at the commit that adds this file):
;   MAX_CUT = 3 ............................ agent.py:58  MAX_CUT_TURNS = 3
;   MAX_EMPTY = 3 .......................... agent.py:50  MAX_EMPTY_TURNS = 3
;   c = state.get("cut_turns", 0) .......... agent.py:492
;   guard c >= MAX_CUT -> stop (NO_REPORT) . agent.py:493-499
;   c' = c + 1, nudge count = c + 1 ........ agent.py:500-503
;   e = state.get("empty_turns", 0) ........ agent.py:510
;   guard e >= MAX_EMPTY -> stop ........... agent.py:511-517
;   e' = e + 1, nudge count = e + 1 ........ agent.py:518-521
; Scope and assumptions: a fresh run starts both counters at 0 (state.get default); these are the
; only writes of state["cut_turns"] / state["empty_turns"] (git grep at the same commit); the state
; is persisted unchanged across resume. The query is the negation of "init holds and one step
; preserves 0 <= x <= MAX with 1 <= count <= MAX", for unbounded integers: unsat proves it for
; every number of turns by induction.

(declare-const MAX_CUT Int)
(declare-const MAX_EMPTY Int)
(assert (= MAX_CUT 3))
(assert (= MAX_EMPTY 3))

(define-fun inv ((x Int) (m Int)) Bool (and (<= 0 x) (<= x m)))

; one step of a counter guarded the way the code guards it
(define-fun step-ok ((x Int) (m Int)) Bool
  (=> (inv x m)
      (or (>= x m)                                  ; the run stops: no write, no nudge
          (and (inv (+ x 1) m)                      ; the new counter value
               (<= 1 (+ x 1)) (<= (+ x 1) m)))))    ; the nudge's count against its limit

(declare-const c Int)
(declare-const e Int)
(assert (not (and (inv 0 MAX_CUT) (inv 0 MAX_EMPTY)
                  (step-ok c MAX_CUT) (step-ok e MAX_EMPTY))))
(check-sat)
