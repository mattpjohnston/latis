; =============================================================================
; Latis Formal Security & Policy Invariants (SMT-LIB 2.6 / Z3)
; =============================================================================
; Each proof obligation is isolated in a (push)/(pop) scope and asserts the
; NEGATION of a safety or monotonicity theorem. Every (check-sat) MUST return
; `unsat`, proving the theorem holds universally over all inputs.
; =============================================================================

(set-logic ALL)

; -----------------------------------------------------------------------------
; Shared Domain Sorts
; -----------------------------------------------------------------------------

; Policy profiles from internal/policy/policy.go
(declare-datatype Profile (
  (nsa_hybrid_2026)
  (quantum_leap_2027)
  (cnsa_2_0)
))

; Cryptographic posture lattice from internal/model/types.go
(declare-datatype Posture (
  (posture_pqc_ready)
  (posture_stopgap)
  (posture_quantum_safe)
  (posture_quantum_vulnerable)
))

; ECDSA curves modeled in Policy.EvaluateECDSACurve
(declare-datatype ECDSACurve (
  (curve_p256)
  (curve_p384)
  (curve_p521)
  (curve_other)
))

; Audit-state verification status from internal/model/types.go
(declare-datatype AuditStatus (
  (st_confirmed)
  (st_needs_validation)
  (st_rejected)
))

; Audit-state evidence provenance from internal/model/types.go
(declare-datatype EvidenceSource (
  (src_static)
  (src_wire)
  (src_runtime)
  (src_challenger)
  (src_human)
))

; Adversarial challenger verdict from internal/migrate/types.go
(declare-datatype ChallengerVerdict (
  (v_confirmed)
  (v_rejected)
  (v_inconclusive)
))

; Fleet repository lifecycle status from internal/fleet/types.go
(declare-datatype FleetRepoStatus (
  (repo_pending)
  (repo_completed)
  (repo_budget_deferred)
  (repo_plateau)
  (repo_failed)
))

; =============================================================================
; THEOREM 1: Policy Profile Strictness Total Order & Threshold Monotonicity
; Source: internal/policy/policy.go (Default, EvaluateRSA, EvaluateECDSACurve,
;         EvaluatePQCSig, EvaluatePQCKEM, IsCompliantPosture)
; =============================================================================

(define-fun min_rsa_bits ((p Profile)) Int
  (ite (= p nsa_hybrid_2026) 3072
  (ite (= p quantum_leap_2027) 3072
       3072)))

(define-fun min_pqc_sig_level ((p Profile)) Int
  (ite (= p nsa_hybrid_2026) 2
  (ite (= p quantum_leap_2027) 3
       5)))

(define-fun min_pqc_kem_level ((p Profile)) Int
  (ite (= p nsa_hybrid_2026) 3
  (ite (= p quantum_leap_2027) 3
       5)))

(define-fun allow_classical_stopgap ((p Profile)) Bool
  (ite (= p nsa_hybrid_2026) true
  (ite (= p quantum_leap_2027) false
       false)))

(define-fun is_compliant_posture ((p Profile) (pos Posture)) Bool
  (or (= pos posture_pqc_ready)
      (= pos posture_quantum_safe)
      (and (= pos posture_stopgap) (allow_classical_stopgap p))))

(define-fun eval_rsa ((p Profile) (bits Int)) Posture
  (ite (< bits (min_rsa_bits p))
       posture_quantum_vulnerable
       (ite (not (allow_classical_stopgap p))
            posture_quantum_vulnerable
            posture_stopgap)))

(define-fun eval_ecdsa ((p Profile) (c ECDSACurve)) Posture
  (ite (or (= c curve_p384) (= c curve_p521))
       (ite (not (allow_classical_stopgap p))
            posture_quantum_vulnerable
            posture_stopgap)
       posture_quantum_vulnerable))

(define-fun eval_pqc_sig ((p Profile) (lvl Int)) Posture
  (ite (< lvl (min_pqc_sig_level p))
       (ite (allow_classical_stopgap p)
            posture_quantum_vulnerable
            posture_stopgap)
       posture_pqc_ready))

(define-fun eval_pqc_kem ((p Profile) (lvl Int)) Posture
  (ite (< lvl (min_pqc_kem_level p))
       (ite (allow_classical_stopgap p)
            posture_quantum_vulnerable
            posture_stopgap)
       posture_pqc_ready))

(define-fun compliant_rsa ((p Profile) (bits Int)) Bool
  (is_compliant_posture p (eval_rsa p bits)))

(define-fun compliant_ecdsa ((p Profile) (c ECDSACurve)) Bool
  (is_compliant_posture p (eval_ecdsa p c)))

(define-fun compliant_pqc_sig ((p Profile) (lvl Int)) Bool
  (is_compliant_posture p (eval_pqc_sig p lvl)))

(define-fun compliant_pqc_kem ((p Profile) (lvl Int)) Bool
  (is_compliant_posture p (eval_pqc_kem p lvl)))

; Proof 1a: Strictness total order across all cryptographic primitives:
;   compliant(cnsa-2.0) => compliant(quantum-leap-2027) => compliant(nsa-hybrid-2026)
(push)
(declare-const b Int)
(declare-const sl Int)
(declare-const kl Int)
(declare-const c ECDSACurve)

(assert (not
  (and
    (=> (compliant_rsa cnsa_2_0 b) (compliant_rsa quantum_leap_2027 b))
    (=> (compliant_rsa quantum_leap_2027 b) (compliant_rsa nsa_hybrid_2026 b))
    (=> (compliant_ecdsa cnsa_2_0 c) (compliant_ecdsa quantum_leap_2027 c))
    (=> (compliant_ecdsa quantum_leap_2027 c) (compliant_ecdsa nsa_hybrid_2026 c))
    (=> (compliant_pqc_sig cnsa_2_0 sl) (compliant_pqc_sig quantum_leap_2027 sl))
    (=> (compliant_pqc_sig quantum_leap_2027 sl) (compliant_pqc_sig nsa_hybrid_2026 sl))
    (=> (compliant_pqc_kem cnsa_2_0 kl) (compliant_pqc_kem quantum_leap_2027 kl))
    (=> (compliant_pqc_kem quantum_leap_2027 kl) (compliant_pqc_kem nsa_hybrid_2026 kl)))))
(check-sat)
(pop)

; Proof 1b: RSA key-length monotonicity:
;   b1 <= b2 => compliant_rsa(p, b1) => compliant_rsa(p, b2)
(push)
(declare-const p Profile)
(declare-const b1 Int)
(declare-const b2 Int)

(assert (not
  (=> (<= b1 b2)
      (=> (compliant_rsa p b1) (compliant_rsa p b2)))))
(check-sat)
(pop)

; Proof 1c: PQC security-level monotonicity (both signature and KEM):
;   l1 <= l2 => compliant_pqc(p, l1) => compliant_pqc(p, l2)
(push)
(declare-const p Profile)
(declare-const l1 Int)
(declare-const l2 Int)

(assert (not
  (=> (<= l1 l2)
      (and
        (=> (compliant_pqc_sig p l1) (compliant_pqc_sig p l2))
        (=> (compliant_pqc_kem p l1) (compliant_pqc_kem p l2))))))
(check-sat)
(pop)

; Proof 1d: OpenSSH 10.6 multi-token ML-DSA allowlist (min-level + unknown/other taint)
;           & WarnWeakCrypto fail-closed soundness and monotonicity:
;   - Obsolete @openssh.com ML-DSA names, unrecognized ML-DSA names, or unallowlisted
;     other tokens make the list non-compliant under every profile (even when mixed with
;     an allowlisted ML-DSA algorithm).
;   - Mixed allowlisted ML-DSA lists take the MINIMUM (weakest) NIST level across tokens,
;     so mixing ssh-mldsa87-p384 (5) with ssh-mldsa44-ed25519 (2) never bypasses level 3/5.
;   - WarnWeakCrypto disabled state (no, false, no-pq-kex) always emits a non-compliant
;     finding; enabled/unknown emits no violation.
;   - Allowlisted SSH ML-DSA list compliance obeys cnsa-2.0 => quantum-leap-2027 => nsa-hybrid-2026.
(declare-datatype SSHWarnWeakCryptoState (
  (wwc_enabled)
  (wwc_disabled)
  (wwc_unknown)
))

(define-fun eval_ssh_mldsa_list
  ((p Profile)
   (has_obsolete Bool)
   (has_unknown_mldsa Bool)
   (has_other_classical Bool)
   (has_allowlisted Bool)
   (lvl1 Int)
   (lvl2 Int)) Posture
  (ite (or has_obsolete has_unknown_mldsa has_other_classical (not has_allowlisted))
       posture_quantum_vulnerable
       (eval_pqc_sig p (ite (<= lvl1 lvl2) lvl1 lvl2))))

(define-fun ssh_warn_weak_crypto_violates ((st SSHWarnWeakCryptoState)) Bool
  (= st wwc_disabled))

(push)
(declare-const p Profile)
(declare-const has_obsolete Bool)
(declare-const has_unknown_mldsa Bool)
(declare-const has_other_classical Bool)
(declare-const has_allowlisted Bool)
(declare-const lvl1 Int)
(declare-const lvl2 Int)

(assert (not
  (and
    ; Obsolete, unrecognized ML-DSA, or other unallowlisted token always fails closed.
    (=> (or has_obsolete has_unknown_mldsa has_other_classical)
        (not (is_compliant_posture p
          (eval_ssh_mldsa_list p has_obsolete has_unknown_mldsa has_other_classical has_allowlisted lvl1 lvl2))))
    ; Mixing a weaker ML-DSA token below profile min level cannot be masked by a stronger token.
    (=> (and has_allowlisted (or (< lvl1 (min_pqc_sig_level p)) (< lvl2 (min_pqc_sig_level p))))
        (not (is_compliant_posture p
          (eval_ssh_mldsa_list p has_obsolete has_unknown_mldsa has_other_classical has_allowlisted lvl1 lvl2))))
    ; WarnWeakCrypto disabled always violates; enabled/unknown do not.
    (ssh_warn_weak_crypto_violates wwc_disabled)
    (not (ssh_warn_weak_crypto_violates wwc_enabled))
    (not (ssh_warn_weak_crypto_violates wwc_unknown))
    ; Profile monotonicity across all SSH ML-DSA list configurations.
    (=> (is_compliant_posture cnsa_2_0
          (eval_ssh_mldsa_list cnsa_2_0 has_obsolete has_unknown_mldsa has_other_classical has_allowlisted lvl1 lvl2))
        (is_compliant_posture quantum_leap_2027
          (eval_ssh_mldsa_list quantum_leap_2027 has_obsolete has_unknown_mldsa has_other_classical has_allowlisted lvl1 lvl2)))
    (=> (is_compliant_posture quantum_leap_2027
          (eval_ssh_mldsa_list quantum_leap_2027 has_obsolete has_unknown_mldsa has_other_classical has_allowlisted lvl1 lvl2))
        (is_compliant_posture nsa_hybrid_2026
          (eval_ssh_mldsa_list nsa_hybrid_2026 has_obsolete has_unknown_mldsa has_other_classical has_allowlisted lvl1 lvl2))))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 2: Cross-File Runtime Compatibility Soundness
; Source: internal/scanner/crossfile.go (CheckCrossFileCompat)
; =============================================================================

(define-fun compat_blocked
  ((need_openssl35 Bool)
   (need_go124 Bool)
   (need_mldsa_decode Bool)
   (need_openssh106 Bool)
   (pin_openssl_pre35 Bool)
   (pin_gomod_pre124 Bool)
   (pin_docker_go_pre124 Bool)
   (pin_openssh_pre106 Bool)) Bool
  (let ((old_openssl pin_openssl_pre35)
        (old_go_runtime (or pin_gomod_pre124 pin_docker_go_pre124))
        (old_openssh pin_openssh_pre106))
    (or
      (and old_openssl need_openssl35)
      (and old_openssl need_mldsa_decode)
      (and old_go_runtime need_go124)
      (and old_openssh need_openssh106))))

(define-fun has_runtime_conflict
  ((need_openssl35 Bool)
   (need_go124 Bool)
   (need_mldsa_decode Bool)
   (need_openssh106 Bool)
   (pin_openssl_pre35 Bool)
   (pin_gomod_pre124 Bool)
   (pin_docker_go_pre124 Bool)
   (pin_openssh_pre106 Bool)) Bool
  (or
    (and need_openssl35 pin_openssl_pre35)
    (and need_mldsa_decode pin_openssl_pre35)
    (and need_go124 pin_gomod_pre124)
    (and need_go124 pin_docker_go_pre124)
    (and need_openssh106 pin_openssh_pre106)))

; Proof 2a: Any runtime need conflicting with a pinned legacy runtime MUST block.
(push)
(declare-const need_openssl35 Bool)
(declare-const need_go124 Bool)
(declare-const need_mldsa_decode Bool)
(declare-const need_openssh106 Bool)
(declare-const pin_openssl_pre35 Bool)
(declare-const pin_gomod_pre124 Bool)
(declare-const pin_docker_go_pre124 Bool)
(declare-const pin_openssh_pre106 Bool)

(assert (not
  (=> (has_runtime_conflict need_openssl35 need_go124 need_mldsa_decode need_openssh106
                            pin_openssl_pre35 pin_gomod_pre124 pin_docker_go_pre124 pin_openssh_pre106)
      (compat_blocked need_openssl35 need_go124 need_mldsa_decode need_openssh106
                      pin_openssl_pre35 pin_gomod_pre124 pin_docker_go_pre124 pin_openssh_pre106))))
(check-sat)
(pop)

; Proof 2b: Whenever no legacy runtime pin is present, compat_blocked MUST be false.
(push)
(declare-const need_openssl35 Bool)
(declare-const need_go124 Bool)
(declare-const need_mldsa_decode Bool)
(declare-const need_openssh106 Bool)
(declare-const pin_openssl_pre35 Bool)
(declare-const pin_gomod_pre124 Bool)
(declare-const pin_docker_go_pre124 Bool)
(declare-const pin_openssh_pre106 Bool)

(assert (not
  (=> (and (not pin_openssl_pre35) (not pin_gomod_pre124) (not pin_docker_go_pre124) (not pin_openssh_pre106))
      (not (compat_blocked need_openssl35 need_go124 need_mldsa_decode need_openssh106
                           pin_openssl_pre35 pin_gomod_pre124 pin_docker_go_pre124 pin_openssh_pre106)))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 3: Audit-State Trust-Lattice Monotonicity
; Source: internal/policy/audit_state.go (AuditStateLedger.RecordFindings)
; =============================================================================

(define-fun preserve_existing
  ((st_old AuditStatus) (src_old EvidenceSource)
   (st_new AuditStatus) (src_new EvidenceSource)) Bool
  (or
    ; Guard 1: Static rescan never downgrades non-static or confirmed/rejected entries.
    (and (= src_new src_static)
         (or (not (= src_old src_static))
             (not (= st_old st_needs_validation))))
    ; Guard 2: Never overwrite human or challenger rejection during automated recording.
    (and (= st_old st_rejected)
         (or (= src_old src_human)
             (= src_old src_challenger)))
    ; Guard 3: Unreachable probe (needs_validation) never downgrades confirmed.
    (and (= st_new st_needs_validation)
         (= st_old st_confirmed))))

(define-fun next_status
  ((st_old AuditStatus) (src_old EvidenceSource)
   (st_new AuditStatus) (src_new EvidenceSource)) AuditStatus
  (ite (preserve_existing st_old src_old st_new src_new) st_old st_new))

(define-fun next_source
  ((st_old AuditStatus) (src_old EvidenceSource)
   (st_new AuditStatus) (src_new EvidenceSource)) EvidenceSource
  (ite (preserve_existing st_old src_old st_new src_new) src_old src_new))

; Proof 3a: A static rescan (src_new = static) NEVER alters a non-static entry
; or a confirmed/rejected entry.
(push)
(declare-const st_old AuditStatus)
(declare-const src_old EvidenceSource)
(declare-const st_new AuditStatus)
(declare-const src_new EvidenceSource)

(assert (not
  (=> (and (= src_new src_static)
           (or (not (= src_old src_static))
               (= st_old st_confirmed)
               (= st_old st_rejected)))
      (and (= (next_status st_old src_old st_new src_new) st_old)
           (= (next_source st_old src_old st_new src_new) src_old)))))
(check-sat)
(pop)

; Proof 3b: Automated wire recording (src_new = wire) NEVER overwrites a human
; or challenger rejected entry.
(push)
(declare-const st_old AuditStatus)
(declare-const src_old EvidenceSource)
(declare-const st_new AuditStatus)
(declare-const src_new EvidenceSource)

(assert (not
  (=> (and (= src_new src_wire)
           (= st_old st_rejected)
           (or (= src_old src_human) (= src_old src_challenger)))
      (and (= (next_status st_old src_old st_new src_new) st_old)
           (= (next_source st_old src_old st_new src_new) src_old)))))
(check-sat)
(pop)

; Proof 3c: An unreachable probe (st_new = needs_validation) NEVER downgrades
; a previously confirmed entry.
(push)
(declare-const st_old AuditStatus)
(declare-const src_old EvidenceSource)
(declare-const st_new AuditStatus)
(declare-const src_new EvidenceSource)

(assert (not
  (=> (and (= st_new st_needs_validation)
           (= st_old st_confirmed))
      (and (= (next_status st_old src_old st_new src_new) st_confirmed)
           (= (next_source st_old src_old st_new src_new) src_old)))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 4: Clean-File Skip Losslessness
; Source: internal/policy/audit_state.go (AuditStateLedger.CanSkipCleanFile)
; =============================================================================

(define-fun can_skip_clean_file
  ((clean Bool)
   (finding_count Int)
   (asset_count Int)
   (has_cross_file_signals Bool)
   (policy_match Bool)
   (sha_match Bool)) Bool
  (and clean
       (= finding_count 0)
       (= asset_count 0)
       (not has_cross_file_signals)
       policy_match
       sha_match))

; Proof 4: Under deterministic scanning (same policy & content SHA-256 yields
; identical findings, assets, and cross-file signals), whenever CanSkipCleanFile
; returns true, the delta in (findings, assets, compat_signals) from skipping
; is identically (0, 0, false).
(push)
(declare-const rec_clean Bool)
(declare-const rec_finding_count Int)
(declare-const rec_asset_count Int)
(declare-const rec_has_cross_file_signals Bool)
(declare-const policy_match Bool)
(declare-const sha_match Bool)

(declare-const actual_findings Int)
(declare-const actual_assets Int)
(declare-const actual_cross_file_signals Bool)

; Determinism axiom: matching policy + SHA-256 guarantees identical scan output.
(assert (=> (and policy_match sha_match)
            (and (= actual_findings rec_finding_count)
                 (= actual_assets rec_asset_count)
                 (= actual_cross_file_signals rec_has_cross_file_signals))))

; Valid ledger record invariant: counts are non-negative.
(assert (>= rec_finding_count 0))
(assert (>= rec_asset_count 0))

; Skipping contributes (0, 0, false), so delta vs full rescan is
; (actual_findings - 0, actual_assets - 0, actual_cross_file_signals != false).
(assert (not
  (=> (can_skip_clean_file rec_clean rec_finding_count rec_asset_count
                           rec_has_cross_file_signals policy_match sha_match)
      (and (= (- actual_findings 0) 0)
           (= (- actual_assets 0) 0)
           (not actual_cross_file_signals)))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 5: Challenger Fail-Closed Soundness
; Source: internal/migrate/challenger.go (runChallengerAtCommit,
;         ParseChallengerVerdict, finalizeChallengerPayload,
;         resolveCollectedChallengerVerdicts)
; =============================================================================

(define-fun resolve_challenger_verdict
  ((saw_confirmed Bool)
   (saw_rejected Bool)
   (saw_inconclusive Bool)
   (truncated Bool)
   (unclosed_fence Bool)
   (too_many_malformed_json Bool)
   (has_issues Bool)) ChallengerVerdict
  (ite truncated
       v_inconclusive
  (ite unclosed_fence
       v_inconclusive
  (ite too_many_malformed_json
       v_inconclusive
  (ite saw_inconclusive
       v_inconclusive
  (ite (and saw_confirmed has_issues)
       v_inconclusive
  (ite (and saw_confirmed saw_rejected)
       v_inconclusive
  (ite saw_confirmed
       v_confirmed
  (ite saw_rejected
       v_rejected
       v_inconclusive)))))))))

; Proof 5: verdict_out = confirmed IMPLIES
;   saw_confirmed && !saw_rejected && !saw_inconclusive &&
;   !truncated && !unclosed_fence && !too_many_malformed_json && !has_issues
(push)
(declare-const saw_confirmed Bool)
(declare-const saw_rejected Bool)
(declare-const saw_inconclusive Bool)
(declare-const truncated Bool)
(declare-const unclosed_fence Bool)
(declare-const too_many_malformed_json Bool)
(declare-const has_issues Bool)

(assert (not
  (=> (= (resolve_challenger_verdict saw_confirmed saw_rejected saw_inconclusive
                                     truncated unclosed_fence too_many_malformed_json has_issues)
         v_confirmed)
      (and saw_confirmed
           (not saw_rejected)
           (not saw_inconclusive)
           (not truncated)
           (not unclosed_fence)
           (not too_many_malformed_json)
           (not has_issues)))))
(check-sat)
(pop)

; =============================================================================
; THEOREM 6: Fleet Budget Enforcement, Resumable Checkpoint Soundness, and
;            PR Tracking Idempotency & Non-Downgrade
; Source: internal/fleet/fleet.go (executeBudgetedRepoMigration, effectiveMaxWave),
;         internal/fleet/checkpoint.go (CanSkipRepo, UpsertPR),
;         internal/fleet/invariants.go (ValidateInvariants)
; =============================================================================

(declare-datatypes ((FleetPRStatus 0)) (
  ((pr_local_branch) (pr_opened) (pr_merged) (pr_closed))))

(define-fun fleet_effective_max_wave
  ((fleet_max_wave Int) (repo_wave Int)) Int
  (ite (and (> fleet_max_wave 0) (> repo_wave 0))
       (ite (<= fleet_max_wave repo_wave) fleet_max_wave repo_wave)
  (ite (> fleet_max_wave 0)
       fleet_max_wave
  (ite (> repo_wave 0)
       repo_wave
       3))))

; Note: cum_opened_prs is intentionally NOT constrained to <= max_open_prs in the
; precondition so lowered-budget --resume runs (where prior runs already opened more
; PRs than the new max_open_prs) are faithfully modeled.
(define-fun fleet_within_budget
  ((max_repos Int) (used_repos Int)
   (max_steps Int) (used_steps Int)
   (max_open_prs Int) (cum_opened_prs Int) (run_opened_prs Int)
   (fleet_max_wave Int) (repo_wave Int) (step_wave Int)) Bool
  (and (>= max_repos 0)
       (>= used_repos 0)
       (>= max_steps 0)
       (>= used_steps 0)
       (>= max_open_prs 0)
       (>= cum_opened_prs 0)
       (>= run_opened_prs 0)
       (>= fleet_max_wave 0) (<= fleet_max_wave 3)
       (>= repo_wave 0) (<= repo_wave 3)
       (>= step_wave 1) (<= step_wave 3)
       (=> (> max_repos 0) (<= used_repos max_repos))
       (=> (> max_steps 0) (<= used_steps max_steps))
       (=> (> max_open_prs 0) (<= run_opened_prs max_open_prs))))

; Models both budgeted install-gate (is_plan_step = false, opens at most +1 PR)
; and budgeted plan steps (is_plan_step = true, increments used_steps by 1 and opens at most +1 PR).
(define-fun fleet_can_execute_action
  ((max_repos Int) (used_repos Int) (repo_already_touched Bool)
   (max_steps Int) (used_steps Int)
   (max_open_prs Int) (cum_opened_prs Int) (run_opened_prs Int)
   (fleet_max_wave Int) (repo_wave Int) (step_wave Int)
   (is_plan_step Bool) (open_prs_mode Bool) (already_opened Bool)) Bool
  (and
    (=> is_plan_step (<= step_wave (fleet_effective_max_wave fleet_max_wave repo_wave)))
    (not (and (> max_repos 0) (not repo_already_touched) (>= used_repos max_repos)))
    (not (and is_plan_step (> max_steps 0) (>= used_steps max_steps)))
    (not (and open_prs_mode
              (> max_open_prs 0)
              (not already_opened)
              (or (>= cum_opened_prs max_open_prs)
                  (>= run_opened_prs max_open_prs))))))

(define-fun fleet_next_used_repos
  ((can_exec Bool) (used_repos Int) (repo_already_touched Bool)) Int
  (ite (and can_exec (not repo_already_touched))
       (+ used_repos 1)
       used_repos))

(define-fun fleet_next_used_steps
  ((can_exec Bool) (used_steps Int) (is_plan_step Bool)) Int
  (ite (and can_exec is_plan_step)
       (+ used_steps 1)
       used_steps))

(define-fun fleet_opens_new_pr
  ((can_exec Bool) (open_prs_mode Bool) (action_opens_pr Bool) (already_opened Bool)) Bool
  (and can_exec open_prs_mode action_opens_pr (not already_opened)))

; Proof 6a: Fleet budget & wave-ceiling enforcement invariant preservation.
; For all valid preconditions (including lowered-budget --resume where cum_opened_prs > max_open_prs),
; executing or deferring a budgeted gate or step action NEVER violates max_repos, max_steps,
; per-run max_open_prs, cumulative max_open_prs growth, or effective_max_wave.
(push)
(declare-const max_repos Int)
(declare-const used_repos Int)
(declare-const repo_already_touched Bool)
(declare-const max_steps Int)
(declare-const used_steps Int)
(declare-const max_open_prs Int)
(declare-const cum_opened_prs Int)
(declare-const run_opened_prs Int)
(declare-const fleet_max_wave Int)
(declare-const repo_wave Int)
(declare-const step_wave Int)
(declare-const is_plan_step Bool)
(declare-const open_prs_mode Bool)
(declare-const already_opened Bool)
(declare-const action_opens_pr Bool)

(define-fun within_precondition () Bool
  (fleet_within_budget max_repos used_repos max_steps used_steps
                       max_open_prs cum_opened_prs run_opened_prs
                       fleet_max_wave repo_wave step_wave))

(define-fun can_exec () Bool
  (fleet_can_execute_action max_repos used_repos repo_already_touched
                            max_steps used_steps
                            max_open_prs cum_opened_prs run_opened_prs
                            fleet_max_wave repo_wave step_wave
                            is_plan_step open_prs_mode already_opened))

(define-fun next_used_repos () Int
  (fleet_next_used_repos can_exec used_repos repo_already_touched))

(define-fun next_used_steps () Int
  (fleet_next_used_steps can_exec used_steps is_plan_step))

(define-fun opens_new () Bool
  (fleet_opens_new_pr can_exec open_prs_mode action_opens_pr already_opened))

(define-fun next_cum_opened () Int
  (ite opens_new (+ cum_opened_prs 1) cum_opened_prs))

(define-fun next_run_opened () Int
  (ite opens_new (+ run_opened_prs 1) run_opened_prs))

(assert (not
  (=> within_precondition
      (and (>= next_used_repos 0)
           (>= next_used_steps 0)
           (>= next_cum_opened cum_opened_prs)
           (>= next_run_opened run_opened_prs)
           (=> (> max_repos 0) (<= next_used_repos max_repos))
           (=> (> max_steps 0) (<= next_used_steps max_steps))
           (=> (> max_open_prs 0) (<= next_run_opened max_open_prs))
           (=> (> max_open_prs 0)
               (or (<= next_cum_opened max_open_prs)
                   (= next_cum_opened cum_opened_prs)))
           (=> (and can_exec is_plan_step)
               (and (<= step_wave (fleet_effective_max_wave fleet_max_wave repo_wave))
                    (=> (> fleet_max_wave 0) (<= step_wave fleet_max_wave))
                    (=> (> repo_wave 0) (<= step_wave repo_wave))))))))
(check-sat)
(pop)

; Uninterpreted deterministic repository evaluation function over every input that can
; change scan findings, endpoint discovery/probing, or planned remediation steps.
; Integer IDs represent non-empty canonical strings/digests (0 = empty/missing).
(declare-fun fleet_eval_repo
  (Int Int Int Int Int Int Int Int Int Bool Bool Bool Bool Bool Bool Int Int Int Int) Int)

(define-fun migration_inputs_match
  ((head_prev Int) (head_cur Int)
   (tree_prev Int) (tree_cur Int)
   (base_sha_prev Int) (base_sha_cur Int)
   (policy_prev Int) (policy_cur Int)
   (policy_digest_prev Int) (policy_digest_cur Int)
   (base_prev Int) (base_cur Int)
   (path_prev Int) (path_cur Int)
   (tool_prev Int) (tool_cur Int)
   (inc_tests_prev Bool) (inc_tests_cur Bool)
   (use_audit_prev Bool) (use_audit_cur Bool)
   (targets_prev Int) (targets_cur Int)
   (fb_hash_prev Int) (fb_hash_cur Int)
   (audit_hash_prev Int) (audit_hash_cur Int)) Bool
  (and (not (= path_prev 0)) (= path_prev path_cur)
       (not (= base_prev 0)) (= base_prev base_cur)
       (= base_sha_prev base_sha_cur)
       (not (= policy_prev 0)) (= policy_prev policy_cur)
       (not (= policy_digest_prev 0)) (= policy_digest_prev policy_digest_cur)
       (not (= head_prev 0)) (= head_prev head_cur)
       (not (= tree_prev 0)) (= tree_prev tree_cur)
       (not (= tool_prev 0)) (= tool_prev tool_cur)
       (= inc_tests_prev inc_tests_cur)
       (= use_audit_prev use_audit_cur)
       (= targets_prev targets_cur)
       (= fb_hash_prev fb_hash_cur)
       (= audit_hash_prev audit_hash_cur)))

(define-fun resume_key_matches
  ((head_prev Int) (head_cur Int)
   (tree_prev Int) (tree_cur Int)
   (base_sha_prev Int) (base_sha_cur Int)
   (content_prev Int) (content_cur Int)
   (policy_prev Int) (policy_cur Int)
   (policy_digest_prev Int) (policy_digest_cur Int)
   (base_prev Int) (base_cur Int)
   (path_prev Int) (path_cur Int)
   (tool_prev Int) (tool_cur Int)
   (inc_tests_prev Bool) (inc_tests_cur Bool)
   (use_audit_prev Bool) (use_audit_cur Bool)
   (save_audit_prev Bool) (save_audit_cur Bool)
   (discover_prev Bool) (discover_cur Bool)
   (probe_live_prev Bool) (probe_live_cur Bool)
   (probe_insec_prev Bool) (probe_insec_cur Bool)
   (probe_timeout_prev Int) (probe_timeout_cur Int)
   (targets_prev Int) (targets_cur Int)
   (fb_hash_prev Int) (fb_hash_cur Int)
   (audit_hash_prev Int) (audit_hash_cur Int)) Bool
  (and (migration_inputs_match
         head_prev head_cur tree_prev tree_cur base_sha_prev base_sha_cur
         policy_prev policy_cur policy_digest_prev policy_digest_cur
         base_prev base_cur path_prev path_cur tool_prev tool_cur
         inc_tests_prev inc_tests_cur use_audit_prev use_audit_cur
         targets_prev targets_cur fb_hash_prev fb_hash_cur
         audit_hash_prev audit_hash_cur)
       (not (= content_prev 0)) (= content_prev content_cur)
       (= save_audit_prev save_audit_cur)
       (= discover_prev discover_cur)
       (= probe_live_prev probe_live_cur)
       (= probe_insec_prev probe_insec_cur)
       (=> probe_live_prev (= probe_timeout_prev probe_timeout_cur))))

(define-fun can_skip_repo
  ((prev_status FleetRepoStatus)
   (prev_has_resume_key Bool)
   (key_match Bool)
   (cbom_exists Bool)
   (discover_cur Bool)
   (prev_has_probe Bool)
   (live_cbom_ok Bool)
   (migrate_mode Bool)
   (cur_dry_run Bool)
   (plan_steps Int)
   (has_migrate_record Bool)
   (prev_dry_run Bool)
   (all_step_branches_verified Bool)
   (install_gate_mode Bool)
   (gate_branch_verified Bool)) Bool
  (and (= prev_status repo_completed)
       prev_has_resume_key
       key_match
       cbom_exists
       (=> discover_cur prev_has_probe)
       live_cbom_ok
       (not (and migrate_mode (> plan_steps 0) (not has_migrate_record)))
       (not (and migrate_mode has_migrate_record prev_dry_run))
       (=> (and migrate_mode (not cur_dry_run) (> plan_steps 0))
           (and all_step_branches_verified
                (=> install_gate_mode gate_branch_verified)))))

; Proof 6b: Resumable checkpoint skip soundness (cached == fresh congruence + F1/F2/F3/F5/V3/V5/V6).
; Whenever can_skip_repo holds:
; 1. The cached repo evaluation equals a fresh evaluation by congruence of fleet_eval_repo.
; 2. prev_status = repo_completed, prev_has_resume_key, cbom_exists, (discover_cur => prev_has_probe),
;    live_cbom_ok, and (not migrate_mode || plan_steps = 0 || (has_migrate_record && not prev_dry_run)).
; 3. Any content digest mismatch (F1/V3), changed scan/discovery/probe/target/base_sha input (F2/V5),
;    missing resume_key or changed tool_version/policy_digest (F3/V4), unverified remediation or gate
;    branch (F5), or non-completed status is NEVER skipped.
(push)
(declare-const prev_status FleetRepoStatus)
(declare-const prev_has_resume_key Bool)
(declare-const head_prev Int)
(declare-const head_cur Int)
(declare-const tree_prev Int)
(declare-const tree_cur Int)
(declare-const base_sha_prev Int)
(declare-const base_sha_cur Int)
(declare-const content_prev Int)
(declare-const content_cur Int)
(declare-const policy_prev Int)
(declare-const policy_cur Int)
(declare-const policy_digest_prev Int)
(declare-const policy_digest_cur Int)
(declare-const base_prev Int)
(declare-const base_cur Int)
(declare-const path_prev Int)
(declare-const path_cur Int)
(declare-const tool_prev Int)
(declare-const tool_cur Int)
(declare-const inc_tests_prev Bool)
(declare-const inc_tests_cur Bool)
(declare-const use_audit_prev Bool)
(declare-const use_audit_cur Bool)
(declare-const save_audit_prev Bool)
(declare-const save_audit_cur Bool)
(declare-const discover_prev Bool)
(declare-const discover_cur Bool)
(declare-const probe_live_prev Bool)
(declare-const probe_live_cur Bool)
(declare-const probe_insec_prev Bool)
(declare-const probe_insec_cur Bool)
(declare-const probe_timeout_prev Int)
(declare-const probe_timeout_cur Int)
(declare-const targets_prev Int)
(declare-const targets_cur Int)
(declare-const fb_hash_prev Int)
(declare-const fb_hash_cur Int)
(declare-const audit_hash_prev Int)
(declare-const audit_hash_cur Int)
(declare-const cbom_exists Bool)
(declare-const prev_has_probe Bool)
(declare-const live_cbom_ok Bool)
(declare-const migrate_mode Bool)
(declare-const cur_dry_run Bool)
(declare-const plan_steps Int)
(declare-const has_migrate_record Bool)
(declare-const prev_dry_run Bool)
(declare-const all_step_branches_verified Bool)
(declare-const install_gate_mode Bool)
(declare-const gate_branch_verified Bool)

(assert (>= plan_steps 0))

(define-fun key_match () Bool
  (resume_key_matches
    head_prev head_cur tree_prev tree_cur base_sha_prev base_sha_cur
    content_prev content_cur policy_prev policy_cur policy_digest_prev policy_digest_cur
    base_prev base_cur path_prev path_cur tool_prev tool_cur
    inc_tests_prev inc_tests_cur use_audit_prev use_audit_cur
    save_audit_prev save_audit_cur discover_prev discover_cur
    probe_live_prev probe_live_cur probe_insec_prev probe_insec_cur
    probe_timeout_prev probe_timeout_cur
    targets_prev targets_cur fb_hash_prev fb_hash_cur
    audit_hash_prev audit_hash_cur))

(define-fun skip_ok () Bool
  (can_skip_repo prev_status prev_has_resume_key key_match cbom_exists
                 discover_cur prev_has_probe live_cbom_ok
                 migrate_mode cur_dry_run plan_steps has_migrate_record prev_dry_run
                 all_step_branches_verified install_gate_mode gate_branch_verified))

(define-fun cached_eval () Int
  (fleet_eval_repo head_prev tree_prev base_sha_prev content_prev policy_prev policy_digest_prev
                   base_prev path_prev tool_prev inc_tests_prev use_audit_prev
                   save_audit_prev discover_prev probe_live_prev probe_insec_prev
                   (ite probe_live_prev probe_timeout_prev 0)
                   targets_prev fb_hash_prev audit_hash_prev))

(define-fun fresh_eval () Int
  (fleet_eval_repo head_cur tree_cur base_sha_cur content_cur policy_cur policy_digest_cur
                   base_cur path_cur tool_cur inc_tests_cur use_audit_cur
                   save_audit_cur discover_cur probe_live_cur probe_insec_cur
                   (ite probe_live_cur probe_timeout_cur 0)
                   targets_cur fb_hash_cur audit_hash_cur))

(assert (not
  (and
    ; Cached-equals-fresh semantic equivalence (congruence over all deterministic inputs).
    (=> skip_ok (= cached_eval fresh_eval))
    ; Artifact, probe, and non-dry-run migration record soundness conclusions (V6).
    (=> skip_ok
        (and (= prev_status repo_completed)
             prev_has_resume_key
             cbom_exists
             (=> discover_cur prev_has_probe)
             live_cbom_ok
             (or (not migrate_mode)
                 (= plan_steps 0)
                 (and has_migrate_record (not prev_dry_run)))
             (not (and migrate_mode has_migrate_record prev_dry_run))))
    ; F1/V3: any working-tree content change, missing digest, non-git checkout, or moved HEAD/base never skips.
    (=> (or (= content_prev 0) (= content_cur 0) (not (= content_prev content_cur))
            (= head_cur 0) (= tree_cur 0)
            (not (= head_prev head_cur)) (not (= tree_prev tree_cur))
            (not (= base_sha_prev base_sha_cur)))
        (not skip_ok))
    ; F2/V5: any scan, discovery, probe, or manifest target change never skips.
    (=> (or (not (= targets_prev targets_cur))
            (not (= inc_tests_prev inc_tests_cur))
            (not (= discover_prev discover_cur))
            (not (= probe_live_prev probe_live_cur))
            (not (= probe_insec_prev probe_insec_cur))
            (and probe_live_cur (not (= probe_timeout_prev probe_timeout_cur)))
            (not (= use_audit_prev use_audit_cur))
            (not (= save_audit_prev save_audit_cur)))
        (not skip_ok))
    ; F3/V4: legacy checkpoint without resume_key or changed tool/policy identity never skips.
    (=> (or (not prev_has_resume_key)
            (= tool_prev 0) (= tool_cur 0) (not (= tool_prev tool_cur))
            (not (= policy_digest_prev policy_digest_cur)))
        (not skip_ok))
    ; F5: completed repo with unverified/reset remediation or gate branch never skips.
    (=> (and migrate_mode (not cur_dry_run) (> plan_steps 0)
             (or (not all_step_branches_verified)
                 (and install_gate_mode (not gate_branch_verified))))
        (not skip_ok))
    ; Non-completed statuses never skip.
    (=> (or (= prev_status repo_budget_deferred)
            (= prev_status repo_failed)
            (= prev_status repo_plateau)
            (= prev_status repo_pending))
        (not skip_ok)))))
(check-sat)
(pop)

(define-fun upsert_effective_status
  ((prev_existed Bool)
   (prev_status FleetPRStatus)
   (req_status FleetPRStatus)) FleetPRStatus
  (ite (and prev_existed (= prev_status pr_opened) (= req_status pr_local_branch))
       pr_opened
       req_status))

(define-fun upsert_pr_newly_opened
  ((prev_existed Bool)
   (prev_status FleetPRStatus)
   (req_status FleetPRStatus)) Bool
  (and (= (upsert_effective_status prev_existed prev_status req_status) pr_opened)
       (not (and prev_existed (= prev_status pr_opened)))))

(define-fun upsert_next_opened_count
  ((opened_count Int)
   (prev_existed Bool)
   (prev_status FleetPRStatus)
   (req_status FleetPRStatus)) Int
  (ite (upsert_pr_newly_opened prev_existed prev_status req_status)
       (+ opened_count 1)
       opened_count))

; Proof 6c: Centralized PR tracking idempotency & non-downgrade across repeated upserts.
; 1. If prev_existed && prev_status = pr_opened, newly_opened is ALWAYS false and count stays unchanged.
; 2. An already-opened PR is NEVER downgraded to pr_local_branch (so a subsequent --open-prs
;    upsert can NEVER double-count it across two steps).
; 3. In all cases next_opened_count increases by at most 1.
(push)
(declare-const opened_count Int)
(declare-const prev_existed Bool)
(declare-const prev_status FleetPRStatus)
(declare-const req_status FleetPRStatus)

(assert (>= opened_count 0))

(define-fun eff_status () FleetPRStatus
  (upsert_effective_status prev_existed prev_status req_status))

(define-fun newly_opened () Bool
  (upsert_pr_newly_opened prev_existed prev_status req_status))

(define-fun next_opened_count () Int
  (upsert_next_opened_count opened_count prev_existed prev_status req_status))

; Two-step sequence: opened -> local_branch -> opened.
(define-fun step1_status () FleetPRStatus
  (upsert_effective_status true pr_opened pr_local_branch))
(define-fun step1_newly () Bool
  (upsert_pr_newly_opened true pr_opened pr_local_branch))
(define-fun step1_count () Int
  (upsert_next_opened_count opened_count true pr_opened pr_local_branch))
(define-fun step2_newly () Bool
  (upsert_pr_newly_opened true step1_status pr_opened))
(define-fun step2_count () Int
  (upsert_next_opened_count step1_count true step1_status pr_opened))

(assert (not
  (and
    (=> (and prev_existed (= prev_status pr_opened))
        (and (not newly_opened)
             (= next_opened_count opened_count)))
    (=> (and prev_existed (= prev_status pr_opened) (= req_status pr_local_branch))
        (= eff_status pr_opened))
    (= step1_status pr_opened)
    (not step1_newly)
    (not step2_newly)
    (= step2_count opened_count)
    (>= next_opened_count opened_count)
    (<= next_opened_count (+ opened_count 1)))))
(check-sat)
(pop)

; Proof 6d: Cross-run PR tracker preservation and cumulative max_open_prs enforcement (F4).
; Regardless of whether --resume is true or false, loading an existing checkpoint in
; state_dir preserves all prior tracked opened PRs (never resetting the tracker on a
; default non-resume inventory or migrate run), so subsequent runs NEVER exceed
; max_open_prs across runs.
(define-fun fleet_loaded_opened_prs
  ((has_existing_ckpt Bool) (existing_opened_prs Int) (resume_flag Bool)) Int
  (ite has_existing_ckpt existing_opened_prs 0))

(push)
(declare-const has_existing_ckpt Bool)
(declare-const existing_opened_prs Int)
(declare-const resume_flag Bool)
(declare-const migrate_mode Bool)
(declare-const max_repos Int)
(declare-const max_steps Int)
(declare-const max_open_prs Int)
(declare-const fleet_max_wave Int)
(declare-const repo_wave Int)
(declare-const step_wave Int)
(declare-const is_plan_step Bool)
(declare-const open_prs_mode Bool)
(declare-const already_opened Bool)
(declare-const action_opens_pr Bool)

(assert (>= existing_opened_prs 0))
(assert (>= max_repos 0))
(assert (>= max_steps 0))
(assert (>= max_open_prs 0))
(assert (and (>= fleet_max_wave 0) (<= fleet_max_wave 3)))
(assert (and (>= repo_wave 0) (<= repo_wave 3)))
(assert (and (>= step_wave 1) (<= step_wave 3)))

(define-fun loaded_opened () Int
  (fleet_loaded_opened_prs has_existing_ckpt existing_opened_prs resume_flag))

(define-fun run2_can_exec () Bool
  (and migrate_mode
       (fleet_can_execute_action max_repos 0 false
                                 max_steps 0
                                 max_open_prs loaded_opened 0
                                 fleet_max_wave repo_wave step_wave
                                 is_plan_step open_prs_mode already_opened)))

(define-fun run2_opens_new () Bool
  (fleet_opens_new_pr run2_can_exec open_prs_mode action_opens_pr already_opened))

(define-fun after_run2_opened () Int
  (ite run2_opens_new (+ loaded_opened 1) loaded_opened))

(assert (not
  (and
    ; Existing tracked PRs are never lost by a non-resume inventory or migrate run.
    (=> has_existing_ckpt (= loaded_opened existing_opened_prs))
    (=> has_existing_ckpt (>= after_run2_opened existing_opened_prs))
    ; Plain inventory run (migrate_mode = false, resume_flag = false) keeps exact PR count.
    (=> (and has_existing_ckpt (not resume_flag) (not migrate_mode))
        (= after_run2_opened existing_opened_prs))
    ; Across runs (even with resume_flag = false), max_open_prs is never exceeded.
    (=> (and has_existing_ckpt (> max_open_prs 0) (<= existing_opened_prs max_open_prs))
        (<= after_run2_opened max_open_prs))
    (=> (and has_existing_ckpt (> max_open_prs 0) (> existing_opened_prs max_open_prs))
        (= after_run2_opened existing_opened_prs)))))
(check-sat)
(pop)

; Proof 6e: Per-PR verified migration-input trust soundness (W2, W3, W6) and
; remote open-PR creation/reuse soundness (W1).
; 1. A tracked PR is NEVER trusted unless it belongs to the same repo_path, carries
;    explicit verified_inputs matching the current migration inputs (eliminating upgrade/
;    waiver/include-tests bypasses in W2 and post-plateau stale PR acceptance in W3),
;    descends from the step's current base branch (W6), and passes branch verification.
; 2. After a tracked PR is merged or closed on the remote (remote_pr_open = false) or when
;    repo_path differs (W1), open_pr_outcome NEVER reuses the stale URL and ALWAYS creates
;    a new PR when gh pr create succeeds.
(define-fun can_trust_tracked_pr
  ((resumed Bool)
   (open_prs_mode Bool)
   (pr_existed Bool)
   (pr_status FleetPRStatus)
   (pr_has_url Bool)
   (repo_path_match Bool)
   (pr_has_verified_inputs Bool)
   (pr_inputs_match Bool)
   (base_is_ancestor Bool)
   (branch_verified Bool)) Bool
  (and pr_existed
       (or resumed (and open_prs_mode (= pr_status pr_opened) pr_has_url))
       repo_path_match
       pr_has_verified_inputs
       pr_inputs_match
       base_is_ancestor
       branch_verified))

; Models openPullRequest / openGatePullRequest after push succeeds:
; returns 0 = fail-closed error, 1 = created new PR, 2 = reused existing open PR URL.
(define-fun open_pr_outcome
  ((existing_same_repo Bool)
   (existing_has_url Bool)
   (remote_pr_open Bool)
   (gh_other_error Bool)) Int
  (ite gh_other_error
       0
       (ite (not remote_pr_open)
            1
            (ite (and existing_same_repo existing_has_url) 2 0))))

(push)
(declare-const resumed Bool)
(declare-const open_prs_mode Bool)
(declare-const pr_existed Bool)
(declare-const pr_status FleetPRStatus)
(declare-const pr_has_url Bool)
(declare-const repo_path_match Bool)
(declare-const pr_has_verified_inputs Bool)
(declare-const pr_inputs_match Bool)
(declare-const base_is_ancestor Bool)
(declare-const branch_verified Bool)
(declare-const existing_same_repo Bool)
(declare-const existing_has_url Bool)
(declare-const remote_pr_open Bool)
(declare-const gh_other_error Bool)

(define-fun trust_ok () Bool
  (can_trust_tracked_pr resumed open_prs_mode pr_existed pr_status pr_has_url
                        repo_path_match pr_has_verified_inputs pr_inputs_match
                        base_is_ancestor branch_verified))

(define-fun pr_res () Int
  (open_pr_outcome existing_same_repo existing_has_url remote_pr_open gh_other_error))

(assert (not
  (and
    ; W2/W3: legacy PR without verified_inputs or with mismatched migration inputs is never trusted.
    (=> (or (not pr_has_verified_inputs) (not pr_inputs_match)) (not trust_ok))
    ; W6: a PR commit that does not descend from the step's base branch is never trusted.
    (=> (not base_is_ancestor) (not trust_ok))
    ; W1/F5: repo_path mismatch or unverified branch is never trusted.
    (=> (or (not repo_path_match) (not branch_verified)) (not trust_ok))
    ; W1: merged or closed remote PR (remote_pr_open = false) never reuses old URL and opens a new PR.
    (=> (and (not remote_pr_open) (not gh_other_error)) (= pr_res 1))
    (=> (not remote_pr_open) (not (= pr_res 2)))
    ; W1 Input C: mismatched repo_path never reuses another repo's PR URL.
    (=> (not existing_same_repo) (not (= pr_res 2)))
    ; Fail-closed on untracked already-exists or any other gh error.
    (=> gh_other_error (= pr_res 0))
    (=> (and remote_pr_open (or (not existing_same_repo) (not existing_has_url))) (= pr_res 0)))))
(check-sat)
(pop)
