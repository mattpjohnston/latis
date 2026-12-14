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

(define-fun can_skip_repo
  ((prev_status FleetRepoStatus)
   (head_sha_match Bool)
   (head_sha_nonempty Bool)
   (policy_match Bool)
   (cbom_exists Bool)
   (migrate_mode Bool)
   (plan_steps Int)
   (has_migrate_record Bool)
   (prev_dry_run Bool)) Bool
  (and (= prev_status repo_completed)
       policy_match
       head_sha_nonempty
       head_sha_match
       cbom_exists
       (not (and migrate_mode (> plan_steps 0) (not has_migrate_record)))
       (not (and migrate_mode has_migrate_record prev_dry_run))))

; Proof 6b: Resumable checkpoint skip soundness.
; Under valid checkpoint invariants (plan_steps >= 0), can_skip_repo IMPLIES
; prev_status = repo_completed, matching non-empty HEAD SHA, matching policy,
; existing CBOM artifact, and (not migrate_mode || plan_steps = 0 ||
; (has_migrate_record && not prev_dry_run)). Any budget_deferred, failed,
; plateau, or pending repository is NEVER skipped.
(push)
(declare-const prev_status FleetRepoStatus)
(declare-const head_sha_match Bool)
(declare-const head_sha_nonempty Bool)
(declare-const policy_match Bool)
(declare-const cbom_exists Bool)
(declare-const migrate_mode Bool)
(declare-const plan_steps Int)
(declare-const has_migrate_record Bool)
(declare-const prev_dry_run Bool)

(assert (>= plan_steps 0))

(assert (not
  (and
    (=> (can_skip_repo prev_status head_sha_match head_sha_nonempty policy_match
                       cbom_exists migrate_mode plan_steps has_migrate_record prev_dry_run)
        (and (= prev_status repo_completed)
             head_sha_nonempty
             head_sha_match
             policy_match
             cbom_exists
             (or (not migrate_mode)
                 (= plan_steps 0)
                 (and has_migrate_record (not prev_dry_run)))
             (not (and migrate_mode has_migrate_record prev_dry_run))))
    (=> (or (= prev_status repo_budget_deferred)
            (= prev_status repo_failed)
            (= prev_status repo_plateau)
            (= prev_status repo_pending))
        (not (can_skip_repo prev_status head_sha_match head_sha_nonempty policy_match
                            cbom_exists migrate_mode plan_steps has_migrate_record prev_dry_run))))))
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

; =============================================================================
; THEOREM 7: Pluggable Rule Pack Isolation, Hardening PR Gate Monotonicity,
;            and Live Exposure Drift Soundness
; Source: internal/model/types.go (PackID, PackID.Includes, ExposureClass),
;         internal/diffgate/diffgate.go (hardening posture regression gate),
;         internal/probe/exposure.go (exposureStrictnessRank, shouldPreferDiscovered,
;                                     DiffExposure)
;
; Modeling boundary:
;   Z3 proves pack isolation/union completeness, hardening PR gate monotonicity,
;   and exposure-rank merge lattice properties over abstract posture and
;   reachability inputs. Fidelity of the concrete extraction layer that derives
;   those inputs (Terraform per-module WAF scoping and rename handling, per-object
;   remediation identity, base-ref waiver/exemption trust boundaries, and live
;   TCP-vs-TLS cleartext detection) is verified by Go boundary tests and targeted
;   mutation testing (scripts/mutate).
; =============================================================================

; Pluggable rule packs from internal/model/types.go
(declare-datatype PackID (
  (pack_pqc)
  (pack_hardening)
  (pack_all)
))

; Declared endpoint exposure classification from internal/model/types.go
(declare-datatype ExposureClass (
  (exp_unknown)
  (exp_public)
  (exp_private)
))

(define-fun pack_includes ((p PackID) (target PackID)) Bool
  (or (= p pack_all)
      (= p target)))

(define-fun exposure_rank ((e ExposureClass)) Int
  (ite (= e exp_private) 3
  (ite (= e exp_public) 2
       1)))

(define-fun merge_exposure ((a ExposureClass) (b ExposureClass)) ExposureClass
  (ite (>= (exposure_rank a) (exposure_rank b)) a b))

(define-fun hardening_gate_fails
  ((p PackID)
   (base_waf Bool) (head_waf Bool)
   (base_access Bool) (head_access Bool)
   (base_api Bool) (head_api Bool)
   (new_unwaived_hardening Bool)) Bool
  (and (pack_includes p pack_hardening)
       (or (and base_waf (not head_waf))
           (and base_access (not head_access))
           (and base_api (not head_api))
           new_unwaived_hardening)))

(define-fun exposure_drift_emitted
  ((p PackID) (declared ExposureClass) (reachable Bool)) Bool
  (and (pack_includes p pack_hardening)
       (= declared exp_private)
       reachable))

; Proof 7a: Pack Isolation & Union Completeness.
; 1. pack_pqc includes pack_pqc and excludes pack_hardening.
; 2. pack_hardening includes pack_hardening and excludes pack_pqc.
; 3. pack_all includes both pack_pqc and pack_hardening.
; 4. Modeling enabled findings (pqc_active, hard_active) gated by pack_includes,
;    the finding set under pack_all equals the exact boolean union of pack_pqc
;    and pack_hardening for all (pqc_active, hard_active).
(push)
(declare-const pqc_active Bool)
(declare-const hard_active Bool)

(define-fun pqc_enabled ((p PackID)) Bool
  (and (pack_includes p pack_pqc) pqc_active))

(define-fun hard_enabled ((p PackID)) Bool
  (and (pack_includes p pack_hardening) hard_active))

(assert (not
  (and
    (pack_includes pack_pqc pack_pqc)
    (not (pack_includes pack_pqc pack_hardening))
    (pack_includes pack_hardening pack_hardening)
    (not (pack_includes pack_hardening pack_pqc))
    (pack_includes pack_all pack_pqc)
    (pack_includes pack_all pack_hardening)
    (= (pqc_enabled pack_pqc) pqc_active)
    (not (hard_enabled pack_pqc))
    (= (hard_enabled pack_hardening) hard_active)
    (not (pqc_enabled pack_hardening))
    (= (pqc_enabled pack_all)
       (or (pqc_enabled pack_pqc) (pqc_enabled pack_hardening)))
    (= (hard_enabled pack_all)
       (or (hard_enabled pack_pqc) (hard_enabled pack_hardening)))
    (= (or (pqc_enabled pack_all) (hard_enabled pack_all))
       (or (or (pqc_enabled pack_pqc) (hard_enabled pack_pqc))
           (or (pqc_enabled pack_hardening) (hard_enabled pack_hardening)))))))
(check-sat)
(pop)

; Proof 7b: Hardening PR Downgrade Gate Monotonicity & Pack Scoping.
; 1. Whenever pack_includes(p, pack_hardening), removing WAF/rate-limiting,
;    removing strict access/mTLS, removing strict API schema, or introducing
;    any unwaived hardening finding ALWAYS implies hardening_gate_fails = true.
; 2. Whenever not pack_includes(p, pack_hardening), hardening_gate_fails is
;    ALWAYS false.
(push)
(declare-const p PackID)
(declare-const base_waf Bool)
(declare-const head_waf Bool)
(declare-const base_access Bool)
(declare-const head_access Bool)
(declare-const base_api Bool)
(declare-const head_api Bool)
(declare-const new_unwaived_hardening Bool)

(define-fun gate_fails () Bool
  (hardening_gate_fails p base_waf head_waf base_access head_access
                        base_api head_api new_unwaived_hardening))

(assert (not
  (and
    (=> (and (pack_includes p pack_hardening) base_waf (not head_waf))
        gate_fails)
    (=> (and (pack_includes p pack_hardening) base_access (not head_access))
        gate_fails)
    (=> (and (pack_includes p pack_hardening) base_api (not head_api))
        gate_fails)
    (=> (and (pack_includes p pack_hardening) new_unwaived_hardening)
        gate_fails)
    (=> (not (pack_includes p pack_hardening))
        (not gate_fails)))))
(check-sat)
(pop)

; Proof 7c: Live Exposure Drift Soundness & Dedup Precedence Lattice.
; 1. Whenever pack_includes(p, pack_hardening) && declared = exp_private && reachable,
;    exposure_drift_emitted is ALWAYS true.
; 2. Whenever not reachable || not pack_includes(p, pack_hardening),
;    exposure_drift_emitted is ALWAYS false.
; 3. merge_exposure is associative, commutative, idempotent, and exp_private is
;    an absorbing top element (merge_exposure(exp_private, x) = exp_private and
;    merge_exposure(x, exp_private) = exp_private for all x).
(push)
(declare-const p PackID)
(declare-const declared ExposureClass)
(declare-const reachable Bool)
(declare-const a ExposureClass)
(declare-const b ExposureClass)
(declare-const c ExposureClass)
(declare-const x ExposureClass)

(assert (not
  (and
    (=> (and (pack_includes p pack_hardening) (= declared exp_private) reachable)
        (exposure_drift_emitted p declared reachable))
    (=> (or (not reachable) (not (pack_includes p pack_hardening)))
        (not (exposure_drift_emitted p declared reachable)))
    (= (merge_exposure (merge_exposure a b) c)
       (merge_exposure a (merge_exposure b c)))
    (= (merge_exposure a b)
       (merge_exposure b a))
    (= (merge_exposure a a) a)
    (= (merge_exposure exp_private x) exp_private)
    (= (merge_exposure x exp_private) exp_private))))
(check-sat)
(pop)
