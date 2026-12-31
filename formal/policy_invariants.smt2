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
  (repo_awaiting_rollout)
  (repo_runtime_verified)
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

; Context 1: Reachability witness confirming stopgap and strict profiles are non-vacuous.
(push)
(echo "OBLIGATION:ctx_1_profile_witnesses")
(assert (and
  (compliant_rsa nsa_hybrid_2026 3072)
  (compliant_ecdsa nsa_hybrid_2026 curve_p384)
  (compliant_pqc_sig cnsa_2_0 5)
  (compliant_pqc_kem cnsa_2_0 5)))
(check-sat)
(pop)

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
(echo "OBLIGATION:proof_1a")
(check-sat)
(pop)

; Exclusion 1a-RSA: Strict profiles never accept any classical RSA key length.
(push)
(declare-const b Int)
(assert (or (compliant_rsa quantum_leap_2027 b)
            (compliant_rsa cnsa_2_0 b)))
(echo "OBLIGATION:proof_1a_strict_rsa_exclusion")
(check-sat)
(pop)

; Exclusion 1a-ECDSA: Strict profiles never accept any classical ECDSA curve.
(push)
(declare-const c ECDSACurve)
(assert (or (compliant_ecdsa quantum_leap_2027 c)
            (compliant_ecdsa cnsa_2_0 c)))
(echo "OBLIGATION:proof_1a_strict_ecdsa_exclusion")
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
(echo "OBLIGATION:proof_1b")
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
(echo "OBLIGATION:proof_1c")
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
(echo "OBLIGATION:proof_1d")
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

; Context 2: Reachability witness for blocking and non-blocking compatibility states.
(push)
(echo "OBLIGATION:ctx_2_compat_witnesses")
(assert (and
  (compat_blocked true false false false true false false false)
  (not (compat_blocked true false false false false false false false))))
(check-sat)
(pop)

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
(echo "OBLIGATION:proof_2a")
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
(echo "OBLIGATION:proof_2b")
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

; Context 3: Reachability witness for audit-state promotion and rejection preservation.
(push)
(echo "OBLIGATION:ctx_3_audit_witnesses")
(assert (and
  (= (next_status st_needs_validation src_static st_confirmed src_wire) st_confirmed)
  (= (next_status st_rejected src_human st_confirmed src_wire) st_rejected)))
(check-sat)
(pop)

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
(echo "OBLIGATION:proof_3a")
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
(echo "OBLIGATION:proof_3b")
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
(echo "OBLIGATION:proof_3c")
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

; Context 4: Reachability witness confirming clean-file skipping can fire.
(push)
(echo "OBLIGATION:ctx_4_skip_witness")
(assert (can_skip_clean_file true 0 0 false true true))
(check-sat)
(pop)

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
(echo "OBLIGATION:proof_4")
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

; Context 5: Reachability witness confirming challenger confirmed verdict is reachable.
(push)
(echo "OBLIGATION:ctx_5_challenger_witness")
(assert (= (resolve_challenger_verdict true false false false false false false) v_confirmed))
(check-sat)
(pop)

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
(echo "OBLIGATION:proof_5")
(check-sat)
(pop)

; Pluggable rule packs from internal/model/types.go & internal/policy/policy.go
(declare-datatype PackID (
  (pack_unset)
  (pack_pqc)
  (pack_hardening)
  (pack_all)
))

(define-fun effective_pack ((p PackID)) PackID
  (ite (= p pack_unset) pack_pqc p))

(define-fun pack_includes ((p PackID) (target PackID)) Bool
  (let ((ep (effective_pack p)))
    (and (not (= target pack_unset))
         (or (= ep pack_all)
             (= ep target)))))

(define-fun pack_union ((a PackID) (b PackID)) PackID
  (let ((ea (effective_pack a))
        (eb (effective_pack b)))
    (ite (or (= ea pack_all) (= eb pack_all) (not (= ea eb)))
         pack_all
         ea)))

; =============================================================================
; THEOREM 6: Fleet Budget Enforcement, Resumable Checkpoint Soundness,
;            Pack-Bound PR Receipts, 3-Way Gate Branch/Key Bijection, and
;            Branch-Keyed PR Upsert Non-Downgrade & MaxOpenPRs Soundness
; Source: internal/fleet/fleet.go (executeBudgetedRepoMigration, effectiveMaxWave,
;                                  trackedPRMatchesContext, canSkipRepoForRun,
;                                  installGateStepIDForPack, installGatePRKey,
;                                  installGateBranchForPack),
;         internal/fleet/checkpoint.go (CanSkipRepo, UpsertPR),
;         internal/fleet/invariants.go (ValidateInvariants)
; =============================================================================

(declare-datatypes ((FleetPRStatus 0)) (
  ((pr_local_branch) (pr_opened) (pr_merged) (pr_closed))))

(declare-datatype FleetGateKey (
  (gate_key_pqc)
  (gate_key_hardening)
  (gate_key_all)
))

(declare-datatype FleetGateBranch (
  (gate_branch_pqc)
  (gate_branch_hardening)
  (gate_branch_all)
))

(define-fun install_gate_step_key ((p PackID)) FleetGateKey
  (let ((ep (effective_pack p)))
    (ite (= ep pack_hardening) gate_key_hardening
    (ite (= ep pack_all)       gate_key_all
                               gate_key_pqc))))

(define-fun install_gate_branch ((p PackID)) FleetGateBranch
  (let ((ep (effective_pack p)))
    (ite (= ep pack_hardening) gate_branch_hardening
    (ite (= ep pack_all)       gate_branch_all
                               gate_branch_pqc))))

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

; Context 6: Reachability witness confirming fleet budget preconditions allow execution.
(push)
(echo "OBLIGATION:ctx_6_fleet_witnesses")
(assert (and
  (fleet_within_budget 5 2 10 3 2 1 1 3 3 2)
  (fleet_can_execute_action 5 2 true 10 3 2 1 1 3 3 2 true true false)))
(check-sat)
(pop)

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
(echo "OBLIGATION:proof_6a")
(check-sat)
(pop)

; Uninterpreted deterministic repository evaluation function over every input that can
; change scan findings, endpoint discovery/probing, or planned remediation steps.
; Integer IDs represent non-empty canonical strings/digests (0 = empty/missing).
(declare-fun fleet_eval_repo
  (Int Int Int Int Int Int Int Int Int Bool Bool Bool Bool Bool Bool Int Int Int Int Int Int) Int)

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
   (audit_hash_prev Int) (audit_hash_cur Int)
   (challenger_prev Int) (challenger_cur Int)) Bool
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
       (= audit_hash_prev audit_hash_cur)
       (= challenger_prev challenger_cur)))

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
   (probe_vantage_prev Int) (probe_vantage_cur Int)
   (targets_prev Int) (targets_cur Int)
   (fb_hash_prev Int) (fb_hash_cur Int)
   (audit_hash_prev Int) (audit_hash_cur Int)
   (challenger_prev Int) (challenger_cur Int)) Bool
  (and (migration_inputs_match
         head_prev head_cur tree_prev tree_cur base_sha_prev base_sha_cur
         policy_prev policy_cur policy_digest_prev policy_digest_cur
         base_prev base_cur path_prev path_cur tool_prev tool_cur
         inc_tests_prev inc_tests_cur use_audit_prev use_audit_cur
         targets_prev targets_cur fb_hash_prev fb_hash_cur
         audit_hash_prev audit_hash_cur challenger_prev challenger_cur)
       (not (= content_prev 0)) (= content_prev content_cur)
       (= save_audit_prev save_audit_cur)
       (= discover_prev discover_cur)
       (= probe_live_prev probe_live_cur)
       (= probe_insec_prev probe_insec_cur)
       (=> probe_live_prev
           (and (= probe_timeout_prev probe_timeout_cur)
                (= probe_vantage_prev probe_vantage_cur)))))

(define-fun can_skip_repo
  ((prev_status FleetRepoStatus)
   (prev_has_resume_key Bool)
   (key_match Bool)
   (scan_cbom_digest_ok Bool)
   (scan_sarif_digest_ok Bool)
   (discover_cur Bool)
   (prev_has_probe Bool)
   (live_artifacts_digest_ok Bool)
   (migrate_report_digest_ok Bool)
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
       scan_cbom_digest_ok
       scan_sarif_digest_ok
       (=> discover_cur prev_has_probe)
       live_artifacts_digest_ok
       migrate_report_digest_ok
       (not (and migrate_mode (> plan_steps 0) (not has_migrate_record)))
       (not (and migrate_mode has_migrate_record prev_dry_run))
       (=> (and migrate_mode (not cur_dry_run) (> plan_steps 0))
           (and all_step_branches_verified
                (=> install_gate_mode gate_branch_verified)))))

; Proof 6b: Resumable checkpoint skip soundness (cached == fresh congruence + F1/F2/F3/F5/V3/V5/V6).
; Whenever can_skip_repo holds:
; 1. The cached repo evaluation equals a fresh evaluation by congruence of fleet_eval_repo.
; 2. prev_status = repo_completed, prev_has_resume_key, scan CBOM & SARIF digest match,
;    (discover_cur => prev_has_probe), live artifact digest match, migrate report digest match,
;    and (not migrate_mode || plan_steps = 0 || (has_migrate_record && not prev_dry_run)).
; 3. Any content digest mismatch (F1/V3), changed scan/discovery/probe/target/base_sha input (F2/V5),
;    missing resume_key or changed tool_version/policy_digest (F3/V4), missing/overwritten scan/probe/
;    migrate artifacts, unverified remediation or gate branch (F5), or non-completed status is NEVER skipped.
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
(declare-const probe_vantage_prev Int)
(declare-const probe_vantage_cur Int)
(declare-const targets_prev Int)
(declare-const targets_cur Int)
(declare-const fb_hash_prev Int)
(declare-const fb_hash_cur Int)
(declare-const audit_hash_prev Int)
(declare-const audit_hash_cur Int)
(declare-const challenger_prev Int)
(declare-const challenger_cur Int)
(declare-const scan_cbom_digest_ok Bool)
(declare-const scan_sarif_digest_ok Bool)
(declare-const prev_has_probe Bool)
(declare-const live_artifacts_digest_ok Bool)
(declare-const migrate_report_digest_ok Bool)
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
    probe_vantage_prev probe_vantage_cur
    targets_prev targets_cur fb_hash_prev fb_hash_cur
    audit_hash_prev audit_hash_cur challenger_prev challenger_cur))

(define-fun skip_ok () Bool
  (can_skip_repo prev_status prev_has_resume_key key_match
                 scan_cbom_digest_ok scan_sarif_digest_ok
                 discover_cur prev_has_probe live_artifacts_digest_ok migrate_report_digest_ok
                 migrate_mode cur_dry_run plan_steps has_migrate_record prev_dry_run
                 all_step_branches_verified install_gate_mode gate_branch_verified))

(define-fun cached_eval () Int
  (fleet_eval_repo head_prev tree_prev base_sha_prev content_prev policy_prev policy_digest_prev
                   base_prev path_prev tool_prev inc_tests_prev use_audit_prev
                   save_audit_prev discover_prev probe_live_prev probe_insec_prev
                   (ite probe_live_prev probe_timeout_prev 0)
                   (ite probe_live_prev probe_vantage_prev 0)
                   targets_prev fb_hash_prev audit_hash_prev challenger_prev))

(define-fun fresh_eval () Int
  (fleet_eval_repo head_cur tree_cur base_sha_cur content_cur policy_cur policy_digest_cur
                   base_cur path_cur tool_cur inc_tests_cur use_audit_cur
                   save_audit_cur discover_cur probe_live_cur probe_insec_cur
                   (ite probe_live_cur probe_timeout_cur 0)
                   (ite probe_live_cur probe_vantage_cur 0)
                   targets_cur fb_hash_cur audit_hash_cur challenger_cur))

(assert (not
  (and
    ; Cached-equals-fresh semantic equivalence (congruence over all deterministic inputs).
    (=> skip_ok (= cached_eval fresh_eval))
    ; Artifact, probe, and non-dry-run migration record soundness conclusions (V6).
    (=> skip_ok
        (and (= prev_status repo_completed)
             prev_has_resume_key
             scan_cbom_digest_ok
             scan_sarif_digest_ok
             (=> discover_cur prev_has_probe)
             live_artifacts_digest_ok
             migrate_report_digest_ok
             (or (not migrate_mode)
                 (= plan_steps 0)
                 (and has_migrate_record (not prev_dry_run)))
             (not (and migrate_mode has_migrate_record prev_dry_run))))
    ; Missing or overwritten scan CBOM/SARIF, live probe CBOM/SARIF, or migration report never skips.
    (=> (or (not scan_cbom_digest_ok)
            (not scan_sarif_digest_ok)
            (not live_artifacts_digest_ok)
            (not migrate_report_digest_ok))
        (not skip_ok))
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
            (and probe_live_cur (not (= probe_vantage_prev probe_vantage_cur)))
            (not (= use_audit_prev use_audit_cur))
            (not (= save_audit_prev save_audit_cur))
            (not (= challenger_prev challenger_cur)))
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
(echo "OBLIGATION:proof_6b")
(check-sat)
(pop)

(declare-datatypes ((RemotePRState 0)) (
  ((remote_open) (remote_merged) (remote_closed))))

(declare-datatypes ((PendingReconcileOutcome 0)) (
  ((pending_none)
   (pending_adopted_open)
   (pending_adopted_closed)
   (pending_adopted_merged)
   (pending_confirmed_absent))))

; Models internal/fleet/fleet.go:reconcileRemotePRStates (reconciling both pr_opened and pr_closed,
; including reopened PRs transitioning pr_closed -> pr_opened).
(define-fun reconcile_pr_status
  ((prev_status FleetPRStatus) (open_prs_mode Bool) (remote_state RemotePRState)) FleetPRStatus
  (ite (and open_prs_mode (or (= prev_status pr_opened) (= prev_status pr_closed)))
       (ite (= remote_state remote_merged)
            pr_merged
       (ite (= remote_state remote_closed)
            pr_closed
            pr_opened))
       prev_status))

; Models CountActiveBudgetPRs: a tracked PR occupies 1 --max-open-prs slot whenever it is
; confirmed pr_opened OR still has an active PendingCreateSHA reservation.
(define-fun pr_occupies_budget
  ((status FleetPRStatus) (has_pending Bool)) Bool
  (or (= status pr_opened) has_pending))

; Full reconciliation including pending PR creation adoption (open, closed, merged, or confirmed absent),
; and fail-closed conflict preservation when a prior closed PR on the same base is reopened while a
; replacement PR also exists (mirrors internal/fleet/fleet.go:reconcileRemotePRStates, which aborts
; reconciliation without mutating prev_status or clearing PendingCreateSHA).
(define-fun same_base_pending_conflict
  ((prev_status FleetPRStatus) (prev_has_pending Bool) (open_prs_mode Bool)
   (remote_state RemotePRState) (pending_outcome PendingReconcileOutcome)) Bool
  (and open_prs_mode
       prev_has_pending
       (= prev_status pr_closed)
       (= remote_state remote_open)
       (or (= pending_outcome pending_adopted_open)
           (= pending_outcome pending_adopted_closed)
           (= pending_outcome pending_adopted_merged))))

(define-fun reconcile_pr_status_full
  ((prev_status FleetPRStatus) (prev_has_pending Bool)
   (open_prs_mode Bool) (remote_state RemotePRState)
   (pending_outcome PendingReconcileOutcome)) FleetPRStatus
  (ite (same_base_pending_conflict prev_status prev_has_pending open_prs_mode remote_state pending_outcome)
       prev_status
  (ite (and open_prs_mode prev_has_pending)
       (ite (= pending_outcome pending_adopted_open)
            pr_opened
       (ite (= pending_outcome pending_adopted_closed)
            pr_closed
       (ite (= pending_outcome pending_adopted_merged)
            pr_merged
            (reconcile_pr_status prev_status open_prs_mode remote_state))))
       (reconcile_pr_status prev_status open_prs_mode remote_state))))

(define-fun reconcile_pr_has_url
  ((prev_has_url Bool) (prev_has_pending Bool)
   (open_prs_mode Bool) (pending_outcome PendingReconcileOutcome)) Bool
  (or prev_has_url
      (and open_prs_mode prev_has_pending
           (or (= pending_outcome pending_adopted_open)
               (= pending_outcome pending_adopted_closed)
               (= pending_outcome pending_adopted_merged)))))

(define-fun reconcile_pr_has_pending
  ((prev_status FleetPRStatus) (prev_has_pending Bool)
   (open_prs_mode Bool) (remote_state RemotePRState)
   (pending_outcome PendingReconcileOutcome)) Bool
  (or (and (not open_prs_mode) prev_has_pending)
      (same_base_pending_conflict prev_status prev_has_pending open_prs_mode remote_state pending_outcome)))

(define-fun has_unreconciled_remote_receipt
  ((status FleetPRStatus) (has_url Bool) (has_pending Bool)) Bool
  (or (= status pr_opened)
      has_pending
      (and (= status pr_closed) has_url)))

; Models internal/fleet/fleet.go gate status resolution when workflow is already on base:
; - reconciliation runs FIRST under --open-prs, then conflict preservation checks the RECONCILED
;   receipt (matching reconcileRemotePRStates -> hasUnreconciledRemoteReceipt in Go);
; - a conflicting reconciled remote receipt (!same_repo_branch) preserves reconciled status & base;
; - an existing/adopted opened gate PR transitions to pr_merged ONLY when --open-prs is active AND
;   origin exists AND matches the tracked repository identity AND confirms base ancestry + remote gate deletion;
; - a previously closed or adopted closed gate PR with URL remains pr_closed so reopening is still reconciled;
; - an unconfirmed pending gate creation in a local-only run stays pr_local_branch.
(define-fun gate_satisfied_saved_status
  ((prev_existed Bool) (same_repo_branch Bool)
   (prev_gate_status FleetPRStatus) (prev_gate_has_url Bool) (prev_has_pending Bool)
   (open_prs_mode Bool) (remote_state RemotePRState)
   (pending_outcome PendingReconcileOutcome)
   (has_origin Bool) (origin_identity_matches Bool) (gate_commit_merged_on_origin Bool)) FleetPRStatus
  (let ((rec_status (reconcile_pr_status_full prev_gate_status prev_has_pending open_prs_mode remote_state pending_outcome))
        (rec_has_url (reconcile_pr_has_url prev_gate_has_url prev_has_pending open_prs_mode pending_outcome))
        (rec_pending (reconcile_pr_has_pending prev_gate_status prev_has_pending open_prs_mode remote_state pending_outcome)))
    (let ((conflicting_unreconciled
            (and prev_existed (not same_repo_branch)
                 (has_unreconciled_remote_receipt rec_status rec_has_url rec_pending))))
      (ite conflicting_unreconciled
           rec_status
      (ite (and prev_existed same_repo_branch (= rec_status pr_opened))
           (ite (and open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin)
                pr_merged
                pr_opened)
      (ite (and prev_existed same_repo_branch (= rec_status pr_closed) rec_has_url)
           pr_closed
      (ite (and prev_existed same_repo_branch rec_pending)
           pr_local_branch
           pr_merged)))))))

(define-fun preserve_legacy_receipt
  ((prev_existed Bool) (same_repo_head Bool) (prev_has_origin_lease Bool)
   (prev_has_url Bool) (prev_has_origin_url Bool) (legacy_origin_matches Bool)) Bool
  (and prev_existed same_repo_head prev_has_origin_lease
       prev_has_url (not prev_has_origin_url) (not legacy_origin_matches)))

(define-fun upgraded_origin_url
  ((prev_has_origin_url Bool) (prev_has_origin_lease Bool)
   (prev_has_url Bool) (legacy_origin_matches Bool)) Bool
  (or prev_has_origin_url
      (and prev_has_origin_lease prev_has_url legacy_origin_matches)))

; Models internal/fleet/fleet.go:reconcileRemotePRStates cross-base pending restoration:
; - if the prior closed PR was reopened (remote_state = remote_open) AND a replacement PR also
;   exists (adopted open/closed/merged), reconciliation fails closed preserving active budget
;   (modeled as conflict_fail_closed = true, keeping reservation active instead of dropping to pr_closed);
; - when confirmed absent, the prior closed PR status, URL, and base are restored and reconciled.
(define-fun cross_base_pending_conflict
  ((has_prior_closed_url Bool) (pending_outcome PendingReconcileOutcome)
   (remote_state RemotePRState)) Bool
  (and has_prior_closed_url
       (= remote_state remote_open)
       (or (= pending_outcome pending_adopted_open)
           (= pending_outcome pending_adopted_closed)
           (= pending_outcome pending_adopted_merged))))

(define-fun cross_base_pending_reconciled_status
  ((has_prior_closed_url Bool) (pending_outcome PendingReconcileOutcome)
   (remote_state RemotePRState)) FleetPRStatus
  (ite (cross_base_pending_conflict has_prior_closed_url pending_outcome remote_state)
       pr_local_branch
  (ite (= pending_outcome pending_adopted_open)
       pr_opened
  (ite (= pending_outcome pending_adopted_closed)
       pr_closed
  (ite (= pending_outcome pending_adopted_merged)
       pr_merged
  (ite (and (= pending_outcome pending_confirmed_absent) has_prior_closed_url)
       (reconcile_pr_status pr_closed true remote_state)
       pr_local_branch))))))

(define-fun cross_base_pending_reconciled_pending
  ((has_prior_closed_url Bool) (pending_outcome PendingReconcileOutcome)
   (remote_state RemotePRState)) Bool
  (cross_base_pending_conflict has_prior_closed_url pending_outcome remote_state))

(define-fun cross_base_pending_reconciled_has_url
  ((has_prior_closed_url Bool) (pending_outcome PendingReconcileOutcome)) Bool
  (or (= pending_outcome pending_adopted_open)
      (= pending_outcome pending_adopted_closed)
      (= pending_outcome pending_adopted_merged)
      (and (= pending_outcome pending_confirmed_absent) has_prior_closed_url)))

; Explicit next-state transition functions for local-only runs (!open_prs_mode) and
; gate-satisfied runs over pending creation SHA, closed remote URL, origin lease SHA,
; legacy receipt preservation/upgrade, and tracked base branch.
(define-fun local_run_saved_base
  ((prev_existed Bool) (same_repo_head Bool) (same_repo_branch Bool)
   (prev_status FleetPRStatus) (prev_has_pending Bool) (prev_has_url Bool)
   (prev_has_origin_lease Bool) (prev_has_origin_url Bool) (legacy_origin_matches Bool)
   (prev_base Int) (req_base Int)) Int
  (ite (or (and prev_existed (not same_repo_branch)
                (or (= prev_status pr_opened) prev_has_pending (and (= prev_status pr_closed) prev_has_url)))
           (preserve_legacy_receipt prev_existed same_repo_head prev_has_origin_lease prev_has_url prev_has_origin_url legacy_origin_matches))
       prev_base
       req_base))

(define-fun gate_satisfied_saved_base
  ((prev_existed Bool) (same_repo_head Bool) (same_repo_branch Bool)
   (prev_status FleetPRStatus) (prev_has_url Bool) (prev_has_pending Bool)
   (prev_has_origin_lease Bool) (prev_has_origin_url Bool) (legacy_origin_matches Bool)
   (open_prs_mode Bool) (remote_state RemotePRState)
   (pending_outcome PendingReconcileOutcome)
   (prev_base Int) (req_base Int)) Int
  (let ((rec_status (reconcile_pr_status_full prev_status prev_has_pending open_prs_mode remote_state pending_outcome))
        (rec_has_url (reconcile_pr_has_url prev_has_url prev_has_pending open_prs_mode pending_outcome))
        (rec_pending (reconcile_pr_has_pending prev_status prev_has_pending open_prs_mode remote_state pending_outcome)))
    (ite (or (and prev_existed (not same_repo_branch)
                  (has_unreconciled_remote_receipt rec_status rec_has_url rec_pending))
             (preserve_legacy_receipt prev_existed same_repo_head prev_has_origin_lease rec_has_url prev_has_origin_url legacy_origin_matches))
         prev_base
         req_base)))

(define-fun local_run_saved_pending
  ((prev_existed Bool) (same_repo_branch Bool) (prev_has_pending Bool)) Bool
  (and prev_existed prev_has_pending))

(define-fun local_run_saved_closed_url
  ((prev_existed Bool) (same_repo_branch Bool) (prev_closed_with_url Bool)) Bool
  (and prev_existed prev_closed_with_url))

(define-fun local_run_saved_origin_lease
  ((prev_existed Bool) (same_repo_head Bool) (prev_has_origin_lease Bool)) Bool
  (and prev_existed same_repo_head prev_has_origin_lease))

(define-fun gate_effective_merged_on_origin
  ((open_prs_mode Bool) (has_origin Bool) (origin_identity_matches Bool)
   (gate_commit_merged_on_origin Bool)) Bool
  (and open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin))

; Models fleet.Run + UpsertPR open/pending PR preservation across repo_path and (head, base) changes:
; - reassigning a repo_id to a different repo_path while pr_opened OR prev_has_pending is ALWAYS rejected;
; - reassigning across repo_path while remote PR history exists with an incompatible origin is rejected;
; - under --open-prs, switching (head, base) while pr_opened is rejected;
; - in local-only runs (--open-prs=false), a pr_local_branch write on a different (head, base)
;   preserves the existing pr_opened record intact rather than overwriting it.
(define-fun fleet_pr_reassignment_allowed
  ((prev_existed Bool) (same_repo_path Bool) (same_branch Bool) (open_prs_mode Bool)
   (prev_status FleetPRStatus) (prev_has_pending Bool)
   (prev_has_remote_history Bool) (origin_matches Bool)) Bool
  (and (not (and prev_existed (or (= prev_status pr_opened) prev_has_pending) (not same_repo_path)))
       (not (and prev_existed (not same_repo_path) prev_has_remote_history (not origin_matches)))
       (not (and prev_existed (= prev_status pr_opened) open_prs_mode (not same_branch)))))

; Unified branch-keyed UpsertPR model from internal/fleet/checkpoint.go.
; PR existence on GitHub is identified by (repo, head branch, base branch), NEVER by --pack.
(define-fun upsert_same_branch
  ((prev_head_nonempty Bool) (req_head_nonempty Bool) (heads_equal Bool)
   (prev_base_nonempty Bool) (req_base_nonempty Bool) (bases_equal Bool)) Bool
  (and (or (not req_head_nonempty) (not prev_head_nonempty) heads_equal)
       (or (not req_base_nonempty) (not prev_base_nonempty) bases_equal)))

(define-fun upsert_effective_status
  ((prev_existed Bool) (same_branch Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)) FleetPRStatus
  (ite (and prev_existed same_branch (= prev_status pr_opened) (= req_status pr_local_branch))
       pr_opened
       req_status))

(define-fun fleet_effective_saved_status
  ((prev_existed Bool) (same_repo_path Bool) (same_branch Bool) (open_prs_mode Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)) FleetPRStatus
  (ite (and prev_existed same_repo_path (= prev_status pr_opened) (not same_branch)
            (not open_prs_mode) (= req_status pr_local_branch))
       pr_opened
       (upsert_effective_status prev_existed same_branch prev_status req_status)))

; Models historical PR reopen reconciliation after successful replacement:
; - when replacement PR is CLOSED and a historical PR is reopened OPEN, reconciled status MUST be pr_opened;
; - when replacement PR is OPEN or MERGED and a historical PR is reopened OPEN, reconciliation MUST fail closed (conflict).
(define-fun historical_pr_conflict
  ((has_historical_pr Bool) (replacement_state RemotePRState) (historical_state RemotePRState)) Bool
  (and has_historical_pr
       (= historical_state remote_open)
       (or (= replacement_state remote_open) (= replacement_state remote_merged))))

(define-fun historical_pr_reconciled_status
  ((has_historical_pr Bool) (replacement_state RemotePRState) (historical_state RemotePRState)) FleetPRStatus
  (ite (historical_pr_conflict has_historical_pr replacement_state historical_state)
       pr_opened
       (ite (and has_historical_pr (= replacement_state remote_closed) (= historical_state remote_open))
            pr_opened
            (reconcile_pr_status pr_opened true replacement_state))))

; Models internal/fleet/checkpoint.go:UpsertPR origin compatibility and remote metadata inheritance:
; - overwriting an opened same-branch PR across incompatible origins is rejected (preserving prev);
; - remote metadata (PRURL, OriginCommitSHA) is NEVER inherited across incompatible origins;
; - a pr_local_branch upsert inherits prev.PRURL only when origin_matches && prev.Status == pr_opened
;   on the same (head, base) branch; non-local-branch status updates inherit prev.PRURL on the same
;   branch when origin_matches && req omits PRURL.
(define-fun upsert_origin_allowed
  ((prev_existed Bool) (same_branch Bool) (origin_matches Bool)
   (prev_status FleetPRStatus)) Bool
  (not (and prev_existed same_branch (= prev_status pr_opened) (not origin_matches))))

(define-fun upsert_saved_status
  ((prev_existed Bool) (same_branch Bool) (origin_matches Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)) FleetPRStatus
  (ite (upsert_origin_allowed prev_existed same_branch origin_matches prev_status)
       (upsert_effective_status prev_existed same_branch prev_status req_status)
       prev_status))

(define-fun upsert_inherits_prev_url
  ((prev_existed Bool) (same_branch Bool) (origin_matches Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)
   (prev_has_url Bool) (req_has_url Bool)) Bool
  (and prev_existed
       same_branch
       origin_matches
       (or (not (= req_status pr_local_branch))
           (= prev_status pr_opened))
       (not req_has_url)
       prev_has_url))

(define-fun upsert_inherits_prev_origin_lease
  ((prev_existed Bool) (same_branch Bool) (origin_matches Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)
   (prev_has_origin_lease Bool) (prev_has_commit Bool) (req_has_origin_lease Bool)) Bool
  (and prev_existed
       same_branch
       origin_matches
       (or (not (= req_status pr_local_branch))
           (= prev_status pr_opened))
       (not req_has_origin_lease)
       (or prev_has_origin_lease
           (and (= prev_status pr_opened) prev_has_commit))))

; Models internal/fleet/checkpoint.go:UpsertPR relocation branch (!same_repo_path):
; when a non-opened, non-pending receipt with remote history relocates to a new checkout path
; on the same head branch with compatible origin, UpsertPR retains OriginCommitSHA (or terminal
; CommitSHA fallback for closed/merged receipts) so subsequent replacements keep --force-with-lease.
(define-fun upsert_relocation_inherits_origin_lease
  ((prev_existed Bool) (same_repo_path Bool) (head_matches Bool) (origin_matches Bool)
   (prev_status FleetPRStatus) (prev_has_pending Bool) (prev_has_remote_history Bool)
   (prev_has_origin_lease Bool) (prev_has_commit Bool) (req_has_origin_lease Bool)) Bool
  (and prev_existed
       (not same_repo_path)
       (not (= prev_status pr_opened))
       (not prev_has_pending)
       prev_has_remote_history
       head_matches
       origin_matches
       (not req_has_origin_lease)
       (or prev_has_origin_lease
           (and (or (= prev_status pr_closed) (= prev_status pr_merged)) prev_has_commit))))

; Composes fleet.go's gate-satisfied requested lease with checkpoint.go:UpsertPR lease inheritance:
; - when not confirmed merged on origin, same-head lease is explicitly preserved even across base switches;
; - when confirmed merged on origin (same branch, matching origin), UpsertPR inherits the historical lease.
(define-fun gate_satisfied_saved_origin_lease
  ((prev_existed Bool) (same_repo_head Bool) (same_branch Bool)
   (prev_status FleetPRStatus) (prev_has_origin_lease Bool) (prev_has_commit Bool)
   (open_prs_mode Bool) (has_origin Bool) (origin_identity_matches Bool)
   (gate_commit_merged_on_origin Bool)) Bool
  (let ((explicit_lease
          (and prev_existed same_repo_head prev_has_origin_lease
               (not (gate_effective_merged_on_origin open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin)))))
    (or explicit_lease
        (upsert_inherits_prev_origin_lease
          prev_existed same_branch origin_identity_matches
          prev_status pr_merged prev_has_origin_lease prev_has_commit explicit_lease))))

(define-fun upsert_pr_newly_opened
  ((prev_existed Bool) (same_branch Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)) Bool
  (and (= (upsert_effective_status prev_existed same_branch prev_status req_status) pr_opened)
       (not (and prev_existed same_branch (= prev_status pr_opened)))))

(define-fun upsert_next_opened_count
  ((opened_count Int)
   (prev_existed Bool) (same_branch Bool)
   (prev_status FleetPRStatus) (req_status FleetPRStatus)) Int
  (ite (upsert_pr_newly_opened prev_existed same_branch prev_status req_status)
       (+ opened_count 1)
       opened_count))

; Proof 6c: Centralized PR tracking idempotency, non-downgrade, replacement accounting,
; gate live-status preservation, reopened-PR restoration, and open-PR reassignment protection.
; 1. On the same branch, if prev_existed && reconciled_status = pr_opened (remote still OPEN),
;    newly_opened is ALWAYS false and count stays unchanged (even across pack switches).
; 2. An already-opened same-branch PR is NEVER downgraded to pr_local_branch.
; 3. A pr_local_branch upsert NEVER inherits a stale remote PRURL when reconciled_status != pr_opened.
; 4. After remote reconciliation transitions pr_opened -> pr_merged or pr_closed, creating a
;    replacement PR (req_status = pr_opened) returns newly_opened = true and increments count by 1.
; 5. Reopening a remotely closed PR restores pr_opened before budget checks.
; 6. Reassigning an already-opened PR to a different repo_path or (head, base) branch is rejected.
; 7. When a gate workflow lands independently on base while GitHub still reports the gate PR OPEN
;    (and gate commit is not merged into base), saved gate status remains pr_opened (budget preserved).
(push)
(declare-const opened_count Int)
(declare-const prev_existed Bool)
(declare-const same_repo_path Bool)
(declare-const same_repo_head Bool)
(declare-const same_branch Bool)
(declare-const prev_status FleetPRStatus)
(declare-const req_status FleetPRStatus)
(declare-const prev_has_url Bool)
(declare-const req_has_url Bool)
(declare-const open_prs_mode Bool)
(declare-const remote_state RemotePRState)
(declare-const pending_outcome PendingReconcileOutcome)
(declare-const has_origin Bool)
(declare-const origin_identity_matches Bool)
(declare-const gate_commit_merged_on_origin Bool)
(declare-const prev_has_pending Bool)
(declare-const prev_has_origin_lease Bool)
(declare-const prev_has_origin_url Bool)
(declare-const legacy_origin_matches Bool)
(declare-const prev_has_commit Bool)
(declare-const req_has_origin_lease Bool)
(declare-const prev_base Int)
(declare-const req_base Int)

(assert (>= opened_count 0))

(define-fun eff_status () FleetPRStatus
  (upsert_effective_status prev_existed same_branch prev_status req_status))

(define-fun inh_url () Bool
  (upsert_inherits_prev_url prev_existed same_branch origin_identity_matches prev_status req_status prev_has_url req_has_url))

(define-fun inh_origin_lease () Bool
  (upsert_inherits_prev_origin_lease prev_existed same_branch origin_identity_matches prev_status req_status prev_has_origin_lease prev_has_commit req_has_origin_lease))

(define-fun origin_upsert_ok () Bool
  (upsert_origin_allowed prev_existed same_branch origin_identity_matches prev_status))

(define-fun origin_upsert_status () FleetPRStatus
  (upsert_saved_status prev_existed same_branch origin_identity_matches prev_status req_status))

(define-fun newly_opened () Bool
  (upsert_pr_newly_opened prev_existed same_branch prev_status req_status))

(define-fun next_opened_count () Int
  (upsert_next_opened_count opened_count prev_existed same_branch prev_status req_status))

; Replacement after remote PR merged or closed: reconciled status is pr_merged/pr_closed.
(define-fun reconciled_after_remote () FleetPRStatus
  (reconcile_pr_status pr_opened true remote_state))
(define-fun replacement_newly () Bool
  (upsert_pr_newly_opened true true reconciled_after_remote pr_opened))
(define-fun replacement_count () Int
  (upsert_next_opened_count opened_count true true reconciled_after_remote pr_opened))

; Reopened PR: pr_closed reconciled against remote_open becomes pr_opened.
(define-fun reopened_status () FleetPRStatus
  (reconcile_pr_status pr_closed true remote_open))

; Gate workflow present on base while gate PR is still OPEN (missing origin, unpublished
; local merge, local-only run, or independently-landed workflow) preserves pr_opened;
; a closed gate PR with URL stays pr_closed across BOTH open_prs_mode=true and open_prs_mode=false;
; an unconfirmed pending gate PR during a local-only run stays pr_local_branch;
; and a conflicting unreconciled gate receipt (!same_branch) preserves both status and base.
(define-fun live_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status true true pr_opened true false open_prs_mode remote_open pending_none has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun closed_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status true true pr_closed true false open_prs_mode remote_closed pending_none has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun pending_local_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status true true pr_local_branch false true false remote_state pending_outcome has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun pending_adopted_open_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status true true pr_local_branch false true true remote_state pending_adopted_open has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun pending_adopted_closed_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status true true pr_local_branch false true true remote_state pending_adopted_closed has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun pending_absent_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status true true pr_local_branch false true true remote_state pending_confirmed_absent has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun conflicting_gate_rec_status () FleetPRStatus
  (reconcile_pr_status_full prev_status prev_has_pending open_prs_mode remote_state pending_outcome))
(define-fun conflicting_gate_rec_has_url () Bool
  (reconcile_pr_has_url prev_has_url prev_has_pending open_prs_mode pending_outcome))
(define-fun conflicting_gate_rec_pending () Bool
  (reconcile_pr_has_pending prev_status prev_has_pending open_prs_mode remote_state pending_outcome))
(define-fun conflicting_gate_saved () FleetPRStatus
  (gate_satisfied_saved_status prev_existed same_branch prev_status prev_has_url prev_has_pending open_prs_mode remote_state pending_outcome has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun conflicting_gate_base () Int
  (gate_satisfied_saved_base prev_existed same_repo_head same_branch prev_status prev_has_url prev_has_pending prev_has_origin_lease prev_has_origin_url legacy_origin_matches open_prs_mode remote_state pending_outcome prev_base req_base))
(define-fun changed_base_adopted_closed_status () FleetPRStatus
  (gate_satisfied_saved_status true false pr_local_branch false true true remote_closed pending_adopted_closed has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun changed_base_adopted_closed_base () Int
  (gate_satisfied_saved_base true true false pr_local_branch false true false true true true remote_closed pending_adopted_closed prev_base req_base))
(define-fun changed_base_confirmed_absent_status () FleetPRStatus
  (gate_satisfied_saved_status true false pr_local_branch false true true remote_open pending_confirmed_absent has_origin origin_identity_matches gate_commit_merged_on_origin))
(define-fun changed_base_confirmed_absent_base () Int
  (gate_satisfied_saved_base true true false pr_local_branch false true false true true true remote_open pending_confirmed_absent prev_base req_base))
(define-fun legacy_unmatched_local_base () Int
  (local_run_saved_base true true false pr_merged false true true false false prev_base req_base))
(define-fun legacy_unmatched_gate_base () Int
  (gate_satisfied_saved_base true true false pr_merged true false true false false true remote_merged pending_none prev_base req_base))
(define-fun legacy_matched_upgraded_origin () Bool
  (upgraded_origin_url false true true true))
(define-fun cross_base_absent_restored_closed () FleetPRStatus
  (cross_base_pending_reconciled_status true pending_confirmed_absent remote_closed))
(define-fun cross_base_absent_reopened () FleetPRStatus
  (cross_base_pending_reconciled_status true pending_confirmed_absent remote_open))
(define-fun cross_base_absent_has_url () Bool
  (cross_base_pending_reconciled_has_url true pending_confirmed_absent))
(define-fun cross_base_conflict_closed_reopened () Bool
  (cross_base_pending_conflict true pending_adopted_closed remote_open))
(define-fun cross_base_conflict_closed_reopened_status () FleetPRStatus
  (cross_base_pending_reconciled_status true pending_adopted_closed remote_open))
(define-fun cross_base_conflict_closed_reopened_pending () Bool
  (cross_base_pending_reconciled_pending true pending_adopted_closed remote_open))
(define-fun cross_base_conflict_budget_occupied () Bool
  (pr_occupies_budget cross_base_conflict_closed_reopened_status cross_base_conflict_closed_reopened_pending))
(define-fun same_base_conflict_closed_reopened () Bool
  (same_base_pending_conflict pr_closed true true remote_open pending_adopted_closed))
(define-fun same_base_conflict_closed_reopened_status () FleetPRStatus
  (reconcile_pr_status_full pr_closed true true remote_open pending_adopted_closed))
(define-fun same_base_conflict_closed_reopened_pending () Bool
  (reconcile_pr_has_pending pr_closed true true remote_open pending_adopted_closed))
(define-fun same_base_conflict_budget_occupied () Bool
  (pr_occupies_budget same_base_conflict_closed_reopened_status same_base_conflict_closed_reopened_pending))
(define-fun relocated_merged_local_lease_inherited () Bool
  (upsert_relocation_inherits_origin_lease true false true true pr_merged false true true false false))
(define-fun relocated_merged_commit_fallback_inherited () Bool
  (upsert_relocation_inherits_origin_lease true false true true pr_merged false true false true false))
(define-fun relocated_incompatible_origin_no_lease () Bool
  (not (upsert_relocation_inherits_origin_lease true false true false pr_merged false true true true false)))
(define-fun pending_relocation_rejected () Bool
  (not (fleet_pr_reassignment_allowed true false true false pr_local_branch true false true)))
(define-fun history_origin_mismatch_relocation_rejected () Bool
  (not (fleet_pr_reassignment_allowed true false true false pr_merged false true false)))
(define-fun replaced_closed_hist_reopened_status () FleetPRStatus
  (historical_pr_reconciled_status true remote_closed remote_open))
(define-fun replaced_open_hist_reopened_conflict () Bool
  (historical_pr_conflict true remote_open remote_open))
(define-fun replaced_merged_hist_reopened_conflict () Bool
  (historical_pr_conflict true remote_merged remote_open))

; Two-step same-branch sequence: opened -> local_branch -> opened.
(define-fun step1_status () FleetPRStatus
  (upsert_effective_status true true pr_opened pr_local_branch))
(define-fun step1_newly () Bool
  (upsert_pr_newly_opened true true pr_opened pr_local_branch))
(define-fun step1_count () Int
  (upsert_next_opened_count opened_count true true pr_opened pr_local_branch))
(define-fun step2_newly () Bool
  (upsert_pr_newly_opened true true step1_status pr_opened))
(define-fun step2_count () Int
  (upsert_next_opened_count step1_count true true step1_status pr_opened))

(assert (not
  (and
    (=> (and prev_existed same_branch (= prev_status pr_opened))
        (and (not newly_opened)
             (= next_opened_count opened_count)))
    (=> (and prev_existed same_branch origin_identity_matches (= prev_status pr_opened) (= req_status pr_local_branch))
        (and (= eff_status pr_opened)
             (=> prev_has_url (or req_has_url inh_url))
             (=> (or prev_has_origin_lease prev_has_commit) (or req_has_origin_lease inh_origin_lease))))
    (=> (and (= req_status pr_local_branch) (not (= prev_status pr_opened)))
        (and (not inh_url)
             (not inh_origin_lease)))
    ; Incompatible origins never inherit remote metadata (PRURL or OriginCommitSHA/fallback) or overwrite an opened receipt.
    (=> (not origin_identity_matches)
        (and (not inh_url)
             (not inh_origin_lease)))
    (=> (and prev_existed same_branch (= prev_status pr_opened) (not origin_identity_matches))
        (and (not origin_upsert_ok)
             (= origin_upsert_status pr_opened)))
    (=> (not (= remote_state remote_open))
        (and replacement_newly
             (= replacement_count (+ opened_count 1))))
    (= reopened_status pr_opened)
    (=> (or (not open_prs_mode) (not has_origin) (not origin_identity_matches) (not gate_commit_merged_on_origin))
        (= live_gate_saved pr_opened))
    (= closed_gate_saved pr_closed)
    (= pending_local_gate_saved pr_local_branch)
    (=> (or (not has_origin) (not origin_identity_matches) (not gate_commit_merged_on_origin))
        (= pending_adopted_open_gate_saved pr_opened))
    (= pending_adopted_closed_gate_saved pr_closed)
    (= pending_absent_gate_saved pr_merged)
    (= changed_base_adopted_closed_status pr_closed)
    (= changed_base_adopted_closed_base prev_base)
    (= changed_base_confirmed_absent_status pr_merged)
    (= changed_base_confirmed_absent_base req_base)
    ; Legacy merged receipts with unmatchable origin preserve prev_base/original receipt;
    ; legacy merged receipts with positively matched origin upgrade OriginRemoteURL cleanly.
    (= legacy_unmatched_local_base prev_base)
    (= legacy_unmatched_gate_base prev_base)
    legacy_matched_upgraded_origin
    ; Cross-base replacement confirmed absent restores prior closed receipt + URL and detects reopens.
    (= cross_base_absent_restored_closed pr_closed)
    (= cross_base_absent_reopened pr_opened)
    cross_base_absent_has_url
    cross_base_conflict_closed_reopened
    (= cross_base_conflict_closed_reopened_status pr_local_branch)
    cross_base_conflict_closed_reopened_pending
    cross_base_conflict_budget_occupied
    same_base_conflict_closed_reopened
    (= same_base_conflict_closed_reopened_status pr_closed)
    same_base_conflict_closed_reopened_pending
    same_base_conflict_budget_occupied
    relocated_merged_local_lease_inherited
    relocated_merged_commit_fallback_inherited
    relocated_incompatible_origin_no_lease
    pending_relocation_rejected
    history_origin_mismatch_relocation_rejected
    ; After successful replacement, closing replacement PR #2 and reopening historical PR #1 restores pr_opened,
    ; while reopening #1 alongside an OPEN or MERGED #2 fails closed with conflict.
    (= replaced_closed_hist_reopened_status pr_opened)
    replaced_open_hist_reopened_conflict
    replaced_merged_hist_reopened_conflict
    ; Local-only and gate-satisfied runs preserve pending creation SHA, closed PR URL,
    ; same-head origin lease/identity (even across base switches), and reconciled status + tracked base branch on conflicting updates.
    (=> (and prev_existed prev_has_pending)
        (local_run_saved_pending prev_existed same_branch prev_has_pending))
    (=> (and prev_existed (= prev_status pr_closed) prev_has_url)
        (local_run_saved_closed_url prev_existed same_branch (and (= prev_status pr_closed) prev_has_url)))
    (=> (and prev_existed same_repo_head prev_has_origin_lease)
        (local_run_saved_origin_lease prev_existed same_repo_head prev_has_origin_lease))
    (=> (and prev_existed same_repo_head prev_has_origin_lease
             (not (gate_effective_merged_on_origin open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin)))
        (gate_satisfied_saved_origin_lease prev_existed same_repo_head same_branch prev_status prev_has_origin_lease prev_has_commit open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin))
    ; Confirmed gate merge on origin (same branch, matching origin) also retains the historical lease via UpsertPR.
    (=> (and prev_existed same_repo_head same_branch (= prev_status pr_opened)
             prev_has_origin_lease (gate_effective_merged_on_origin open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin))
        (gate_satisfied_saved_origin_lease prev_existed same_repo_head same_branch prev_status prev_has_origin_lease prev_has_commit open_prs_mode has_origin origin_identity_matches gate_commit_merged_on_origin))
    (=> (and prev_existed (not same_branch) (or (= prev_status pr_opened) prev_has_pending (and (= prev_status pr_closed) prev_has_url)))
        (= (local_run_saved_base prev_existed same_repo_head same_branch prev_status prev_has_pending prev_has_url prev_has_origin_lease prev_has_origin_url legacy_origin_matches prev_base req_base)
           prev_base))
    (=> (preserve_legacy_receipt prev_existed same_repo_head prev_has_origin_lease prev_has_url prev_has_origin_url legacy_origin_matches)
        (= (local_run_saved_base prev_existed same_repo_head same_branch prev_status prev_has_pending prev_has_url prev_has_origin_lease prev_has_origin_url legacy_origin_matches prev_base req_base)
           prev_base))
    (=> (and prev_existed (not same_branch)
             (has_unreconciled_remote_receipt conflicting_gate_rec_status conflicting_gate_rec_has_url conflicting_gate_rec_pending))
        (and (= conflicting_gate_saved conflicting_gate_rec_status)
             (= conflicting_gate_base prev_base)))
    (=> (and prev_existed (or (= prev_status pr_opened) prev_has_pending) (not same_repo_path))
        (not (fleet_pr_reassignment_allowed prev_existed same_repo_path same_branch open_prs_mode prev_status prev_has_pending prev_has_url origin_identity_matches)))
    (=> (and prev_existed (= prev_status pr_opened) open_prs_mode (not same_branch))
        (not (fleet_pr_reassignment_allowed prev_existed same_repo_path same_branch open_prs_mode prev_status prev_has_pending prev_has_url origin_identity_matches)))
    (=> (and prev_existed same_repo_path (= prev_status pr_opened) (not same_branch)
             (not open_prs_mode) (= req_status pr_local_branch))
        (= (fleet_effective_saved_status prev_existed same_repo_path same_branch open_prs_mode prev_status req_status)
           pr_opened))
    (= step1_status pr_opened)
    (not step1_newly)
    (not step2_newly)
    (= step2_count opened_count)
    (>= next_opened_count opened_count)
    (<= next_opened_count (+ opened_count 1)))))
(echo "OBLIGATION:proof_6c")
(check-sat)
(pop)

; Proof 6f: Cross-run PR tracker preservation, bidirectional remote lifecycle reconciliation,
; same-run ambiguous pending-creation budget reservation, and cumulative + per-run max_open_prs.
(define-fun fleet_loaded_opened_prs
  ((has_existing_ckpt Bool) (existing_opened_prs Int) (resume_flag Bool)) Int
  (ite has_existing_ckpt existing_opened_prs 0))

(define-fun fleet_reconciled_opened_prs
  ((loaded_opened Int) (open_prs_mode Bool)
   (reconciled_closed_or_merged Int) (reconciled_reopened_or_adopted Int)) Int
  (ite open_prs_mode
       (+ (- loaded_opened reconciled_closed_or_merged) reconciled_reopened_or_adopted)
       loaded_opened))

(push)
(declare-const has_existing_ckpt Bool)
(declare-const existing_opened_prs Int)
(declare-const reconciled_closed_or_merged Int)
(declare-const reconciled_reopened_or_adopted Int)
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
(declare-const repo1_ambiguous_pending Bool)

(assert (>= existing_opened_prs 0))
(assert (>= reconciled_closed_or_merged 0))
(assert (<= reconciled_closed_or_merged existing_opened_prs))
(assert (>= reconciled_reopened_or_adopted 0))
(assert (=> (not has_existing_ckpt)
            (and (= reconciled_closed_or_merged 0)
                 (= reconciled_reopened_or_adopted 0))))
(assert (>= max_repos 0))
(assert (>= max_steps 0))
(assert (>= max_open_prs 0))
(assert (and (>= fleet_max_wave 0) (<= fleet_max_wave 3)))
(assert (and (>= repo_wave 0) (<= repo_wave 3)))
(assert (and (>= step_wave 1) (<= step_wave 3)))

(define-fun loaded_opened () Int
  (fleet_loaded_opened_prs has_existing_ckpt existing_opened_prs resume_flag))

(define-fun reconciled_opened () Int
  (fleet_reconciled_opened_prs loaded_opened open_prs_mode
                               reconciled_closed_or_merged reconciled_reopened_or_adopted))

(define-fun run2_can_exec () Bool
  (and migrate_mode
       (fleet_can_execute_action max_repos 0 false
                                 max_steps 0
                                 max_open_prs reconciled_opened 0
                                 fleet_max_wave repo_wave step_wave
                                 is_plan_step open_prs_mode already_opened)))

; Explicit counter transitions for repo 1 (confirmed open PR or ambiguous pending creation).
(define-fun repo1_opened_or_pending () Bool
  (and run2_can_exec open_prs_mode (not already_opened) (or action_opens_pr repo1_ambiguous_pending)))

(define-fun after_repo1_used_repos () Int
  (fleet_next_used_repos run2_can_exec 0 false))

(define-fun after_repo1_used_steps () Int
  (fleet_next_used_steps run2_can_exec 0 is_plan_step))

(define-fun after_repo1_budget_prs () Int
  (ite repo1_opened_or_pending (+ reconciled_opened 1) reconciled_opened))

(define-fun after_repo1_run_usage () Int
  (ite repo1_opened_or_pending 1 0))

; Subsequent repo in the same run checks CountActiveBudgetPRs (including pending creations),
; run usage, and actual repos/steps consumed by repo 1 (gate actions consume 0 steps).
(define-fun repo2_can_open_new () Bool
  (and migrate_mode open_prs_mode
       (fleet_can_execute_action max_repos after_repo1_used_repos false
                                 max_steps after_repo1_used_steps
                                 max_open_prs after_repo1_budget_prs after_repo1_run_usage
                                 fleet_max_wave repo_wave step_wave
                                 true true false)))

(assert (not
  (and
    ; Existing tracked PRs are never lost by a non-resume inventory or migrate run.
    (=> has_existing_ckpt (= loaded_opened existing_opened_prs))
    (=> has_existing_ckpt (>= after_repo1_budget_prs reconciled_opened))
    ; Plain inventory run (migrate_mode = false, open_prs_mode = false) keeps exact PR count.
    (=> (and has_existing_ckpt (not resume_flag) (not migrate_mode) (not open_prs_mode))
        (= after_repo1_budget_prs existing_opened_prs))
    ; Reopened or adopted pending PRs count against max_open_prs before Stage 3 allocates budget.
    (=> (and has_existing_ckpt open_prs_mode (> max_open_prs 0)
             (>= reconciled_opened max_open_prs))
        (not repo1_opened_or_pending))
    ; Unconditional on implementation: whenever an eligible repo hits an ambiguous lost-response
    ; creation under --open-prs, BOTH CountActiveBudgetPRs and run usage MUST increment by 1,
    ; blocking repo 2 under max_open_prs=1.
    (=> (and run2_can_exec open_prs_mode (not already_opened) repo1_ambiguous_pending)
        (and (= after_repo1_budget_prs (+ reconciled_opened 1))
             (= after_repo1_run_usage 1)))
    (=> (and (= max_open_prs 1) (= reconciled_opened 0)
             run2_can_exec open_prs_mode (not already_opened) repo1_ambiguous_pending)
        (not repo2_can_open_new))
    ; A failed/pending gate action on repo 1 (is_plan_step = false) charges 1 repo and 1 PR reservation
    ; while consuming 0 plan steps, so under max_steps=1 and max_open_prs=2 repo 2 can still run 1 in-wave plan step.
    (=> (and (= max_repos 0) (= max_steps 1) (= max_open_prs 2) (= reconciled_opened 0)
             (<= step_wave (fleet_effective_max_wave fleet_max_wave repo_wave))
             (not is_plan_step) run2_can_exec open_prs_mode (not already_opened) repo1_ambiguous_pending)
        (and (= after_repo1_used_repos 1)
             (= after_repo1_used_steps 0)
             (= after_repo1_budget_prs 1)
             repo2_can_open_new))
    ; Across runs (even with resume_flag = false), cumulative and per-run max_open_prs are respected.
    (=> (and has_existing_ckpt (> max_open_prs 0) (<= reconciled_opened max_open_prs))
        (<= after_repo1_budget_prs max_open_prs))
    (=> (and has_existing_ckpt (> max_open_prs 0) (> reconciled_opened max_open_prs))
        (= after_repo1_budget_prs reconciled_opened))
    (=> (> max_open_prs 0) (<= after_repo1_run_usage max_open_prs)))))
(echo "OBLIGATION:proof_6f")
(check-sat)
(pop)

; Proof 6g: Per-PR verified migration-input, step-scope, challenger, and remote-PR-state
; trust soundness, coupled to replacement PR creation and budget accounting.
; 1. Under --open-prs, a tracked PR is reconciled against live remote PR state FIRST;
;    a remotely closed or merged PR is NEVER trusted (trust_ok && open_prs_mode && remote != open is UNSAT).
; 2. A tracked PR is NEVER trusted unless it belongs to the same repo_path, carries explicit
;    verified_inputs matching current migration/challenger inputs, matches the canonical
;    step_scope_digest, has committed base files matching working-tree step files, descends
;    from the step's current base branch, and passes branch verification.
; 3. After a tracked PR is merged or closed on the remote (remote_state != remote_open),
;    it transitions out of pr_opened so replacement creation goes through budget enforcement
;    (newly_opened = true) and NEVER reuses the dead PR URL.
(define-fun can_trust_tracked_pr
  ((resumed Bool)
   (open_prs_mode Bool)
   (pr_existed Bool)
   (raw_pr_status FleetPRStatus)
   (remote_state RemotePRState)
   (remote_refs_match Bool)
   (pr_has_url Bool)
   (repo_path_match Bool)
   (pr_has_verified_inputs Bool)
   (pr_inputs_match Bool)
   (challenger_match Bool)
   (step_scope_match Bool)
   (step_files_match_base Bool)
   (base_is_ancestor Bool)
   (branch_verified Bool)) Bool
  (let ((rec_status (reconcile_pr_status raw_pr_status open_prs_mode remote_state)))
    (and pr_existed
         (not (= rec_status pr_closed))
         (not (= rec_status pr_merged))
         (=> open_prs_mode (and (= rec_status pr_opened) remote_refs_match))
         (or resumed (and open_prs_mode (= rec_status pr_opened) pr_has_url))
         repo_path_match
         pr_has_verified_inputs
         pr_inputs_match
         challenger_match
         step_scope_match
         step_files_match_base
         base_is_ancestor
         branch_verified)))

; Models openPullRequest / openGatePullRequest after push succeeds:
; returns 0 = fail-closed error, 1 = created new PR, 2 = reused existing open PR URL.
(define-fun open_pr_outcome
  ((existing_same_repo Bool)
   (existing_has_url Bool)
   (remote_state RemotePRState)
   (gh_other_error Bool)) Int
  (ite gh_other_error
       0
       (ite (not (= remote_state remote_open))
            1
            (ite (and existing_same_repo existing_has_url) 2 0))))

; Models internal/fleet/fleet.go:reconcilePendingUpdateLease: adopting a different pending-update
; commit SHA invalidates prior VerifiedInputs / challenger approval and StepScopeDigest.
(define-fun adopt_pending_update_verified_inputs
  ((prev_has_verified_inputs Bool) (adopted_different_commit Bool)) Bool
  (and prev_has_verified_inputs (not adopted_different_commit)))

(define-fun adopt_pending_update_scope_match
  ((prev_scope_match Bool) (adopted_different_commit Bool)) Bool
  (and prev_scope_match (not adopted_different_commit)))

(push)
(declare-const resumed Bool)
(declare-const open_prs_mode Bool)
(declare-const pr_existed Bool)
(declare-const raw_pr_status FleetPRStatus)
(declare-const remote_state RemotePRState)
(declare-const remote_refs_match Bool)
(declare-const pr_has_url Bool)
(declare-const repo_path_match Bool)
(declare-const pr_has_verified_inputs Bool)
(declare-const pr_inputs_match Bool)
(declare-const challenger_match Bool)
(declare-const step_scope_match Bool)
(declare-const step_files_match_base Bool)
(declare-const base_is_ancestor Bool)
(declare-const branch_verified Bool)
(declare-const adopted_different_commit Bool)
(declare-const existing_same_repo Bool)
(declare-const existing_has_url Bool)
(declare-const gh_other_error Bool)

(define-fun trust_ok () Bool
  (can_trust_tracked_pr resumed open_prs_mode pr_existed raw_pr_status remote_state remote_refs_match pr_has_url
                        repo_path_match pr_has_verified_inputs pr_inputs_match
                        challenger_match step_scope_match step_files_match_base
                        base_is_ancestor branch_verified))

(define-fun trust_after_pending_update () Bool
  (can_trust_tracked_pr resumed open_prs_mode pr_existed raw_pr_status remote_state remote_refs_match pr_has_url
                        repo_path_match
                        (adopt_pending_update_verified_inputs pr_has_verified_inputs adopted_different_commit)
                        pr_inputs_match
                        challenger_match
                        (adopt_pending_update_scope_match step_scope_match adopted_different_commit)
                        step_files_match_base
                        base_is_ancestor branch_verified))

(define-fun pr_res () Int
  (open_pr_outcome existing_same_repo existing_has_url remote_state gh_other_error))

(assert (not
  (and
    ; Adopting a different interrupted-update commit invalidates prior verification & challenger approval.
    (=> adopted_different_commit (not trust_after_pending_update))
    ; Coupled remote-state and ref soundness: under --open-prs, a remotely closed, merged, or retargeted PR is NEVER trusted.
    (=> (and open_prs_mode (or (not (= remote_state remote_open)) (not remote_refs_match))) (not trust_ok))
    ; Legacy PR without verified_inputs, mismatched migration/challenger inputs, or changed step scope/files is never trusted.
    (=> (or (not pr_has_verified_inputs)
            (not pr_inputs_match)
            (not challenger_match)
            (not step_scope_match)
            (not step_files_match_base))
        (not trust_ok))
    ; A PR commit that does not descend from the step's base branch is never trusted.
    (=> (not base_is_ancestor) (not trust_ok))
    ; repo_path mismatch or unverified branch is never trusted.
    (=> (or (not repo_path_match) (not branch_verified)) (not trust_ok))
    ; Merged or closed remote PR never reuses old URL and opens a new PR when gh succeeds.
    (=> (and (not (= remote_state remote_open)) (not gh_other_error)) (= pr_res 1))
    (=> (not (= remote_state remote_open)) (not (= pr_res 2)))
    ; Mismatched repo_path never reuses another repo's PR URL.
    (=> (not existing_same_repo) (not (= pr_res 2)))
    ; Fail-closed on untracked already-exists or any other gh error.
    (=> gh_other_error (= pr_res 0))
    (=> (and (= remote_state remote_open) (or (not existing_same_repo) (not existing_has_url))) (= pr_res 0)))))
(echo "OBLIGATION:proof_6g")
(check-sat)
(pop)

; Models internal/fleet/fleet.go:trackedPRMatchesContext
(define-fun tracked_pr_matches_context
  ((pr_pack PackID) (want_pack PackID)
   (policy_match Bool) (head_nonempty Bool) (base_sha_match Bool)) Bool
  (and (not (= pr_pack pack_unset))
       (= (effective_pack pr_pack) (effective_pack want_pack))
       policy_match
       head_nonempty
       base_sha_match))

; Models internal/fleet/fleet.go:canSkipRepoForRun layered over CanSkipRepo
(define-fun can_skip_repo_for_run
  ((probe_live Bool)
   (base_can_skip Bool)
   (discover_missing_probe Bool)
   (base_branch_match Bool)
   (prev_repo_pack PackID)
   (want_pack PackID)
   (migrate_live Bool)
   (plan_steps Int)
   (matching_non_gate_prs Int)
   (steps_verified Int)
   (install_gate Bool)
   (gate_pr_exists Bool)
   (gate_key_match Bool)
   (gate_branch_match Bool)
   (gate_ctx_match Bool)
   (gate_status_ok Bool)) Bool
  (and (not probe_live)
       base_can_skip
       (not discover_missing_probe)
       base_branch_match
       (= (effective_pack prev_repo_pack) (effective_pack want_pack))
       (=> (and migrate_live (> plan_steps 0))
           (and (>= matching_non_gate_prs plan_steps)
                (=> (> steps_verified 0) (>= matching_non_gate_prs steps_verified))
                (=> install_gate
                    (and gate_pr_exists
                         gate_key_match
                         gate_branch_match
                         gate_ctx_match
                         gate_status_ok))))))

; Proof 6d: Pack-bound PR receipts, checkpoint skip freshness, and pack-scoped gate key injectivity.
; 1. Legacy receipts with unset pack NEVER satisfy trackedPRMatchesContext.
; 2. Receipts verified under a different effective pack NEVER satisfy trackedPRMatchesContext.
; 3. install_gate_step_key is injective over effective packs (distinct effective packs produce
;    distinct keys, preventing cross-pack gate PR collisions) while pack_unset maps identically
;    to pack_pqc (preserving legacy v1 checkpoints).
; 4. canSkipRepoForRun NEVER skips when probe_live is set, when effective repo pack differs,
;    when live migrate with plan_steps > 0 has fewer verified non-gate PRs than plan_steps
;    (or than steps_verified when positive), or when migrate+install_gate lacks a
;    pack/branch/context-matching gate PR receipt.
(push)
(declare-const p1 PackID)
(declare-const p2 PackID)
(declare-const pr_pack PackID)
(declare-const want_pack PackID)
(declare-const prev_repo_pack PackID)
(declare-const policy_match Bool)
(declare-const head_nonempty Bool)
(declare-const base_sha_match Bool)
(declare-const probe_live Bool)
(declare-const base_can_skip Bool)
(declare-const discover_missing_probe Bool)
(declare-const base_branch_match Bool)
(declare-const migrate_live Bool)
(declare-const plan_steps Int)
(declare-const matching_non_gate_prs Int)
(declare-const steps_verified Int)
(declare-const install_gate Bool)
(declare-const gate_pr_exists Bool)
(declare-const gate_key_match Bool)
(declare-const gate_branch_match Bool)
(declare-const gate_ctx_match Bool)
(declare-const gate_status_ok Bool)

(define-fun skip_res () Bool
  (can_skip_repo_for_run probe_live base_can_skip discover_missing_probe base_branch_match
                         prev_repo_pack want_pack migrate_live plan_steps
                         matching_non_gate_prs steps_verified install_gate
                         gate_pr_exists gate_key_match gate_branch_match gate_ctx_match gate_status_ok))

(assert (not
  (and
    ; Legacy unset-pack receipt never matches any target pack.
    (not (tracked_pr_matches_context pack_unset want_pack policy_match head_nonempty base_sha_match))
    ; Mismatched effective pack receipt never matches.
    (=> (not (= (effective_pack pr_pack) (effective_pack want_pack)))
        (not (tracked_pr_matches_context pr_pack want_pack policy_match head_nonempty base_sha_match)))
    ; 3-way (effective_pack <-> install_gate_branch <-> install_gate_step_key) bijectivity:
    ; distinct effective packs produce distinct branches AND distinct PR keys (zero shared-branch
    ; collision across pqc, hardening, and all), while pack_unset maps identically to pack_pqc.
    (= (= (install_gate_step_key p1) (install_gate_step_key p2))
       (= (effective_pack p1) (effective_pack p2)))
    (= (= (install_gate_branch p1) (install_gate_branch p2))
       (= (effective_pack p1) (effective_pack p2)))
    (= (= (install_gate_branch p1) (install_gate_branch p2))
       (= (install_gate_step_key p1) (install_gate_step_key p2)))
    (= (install_gate_step_key pack_unset) (install_gate_step_key pack_pqc))
    (= (install_gate_branch pack_unset) (install_gate_branch pack_pqc))
    (not (= (install_gate_step_key pack_hardening) (install_gate_step_key pack_all)))
    (not (= (install_gate_step_key pack_hardening) (install_gate_step_key pack_pqc)))
    (not (= (install_gate_step_key pack_all) (install_gate_step_key pack_pqc)))
    (not (= (install_gate_branch pack_hardening) (install_gate_branch pack_all)))
    (not (= (install_gate_branch pack_hardening) (install_gate_branch pack_pqc)))
    (not (= (install_gate_branch pack_all) (install_gate_branch pack_pqc)))
    ; Live probing or pack switching always invalidates checkpoint skip.
    (=> probe_live (not skip_res))
    (=> (not (= (effective_pack prev_repo_pack) (effective_pack want_pack)))
        (not skip_res))
    ; In live migrate with plan_steps > 0, fewer verified non-gate PRs than plan_steps
    ; (or than steps_verified when positive) blocks skip, even if matching_non_gate_prs > 0.
    (=> (and migrate_live (> plan_steps 0) (< matching_non_gate_prs plan_steps))
        (not skip_res))
    (=> (and migrate_live (> plan_steps 0) (> steps_verified 0) (< matching_non_gate_prs steps_verified))
        (not skip_res))
    (=> (and skip_res migrate_live (> plan_steps 0))
        (and (> matching_non_gate_prs 0)
             (>= matching_non_gate_prs plan_steps)))
    ; In live migrate + install_gate, missing or mismatched gate receipt blocks skip.
    (=> (and migrate_live (> plan_steps 0) install_gate
             (or (not gate_pr_exists) (not gate_key_match) (not gate_branch_match) (not gate_ctx_match) (not gate_status_ok)))
        (not skip_res)))))
(echo "OBLIGATION:proof_6d")
(check-sat)
(pop)

; Proof 6e: Branch-keyed UpsertPR non-inheritance on branch mismatch, cross-pack same-branch
; preservation, and PR-map-derived MaxOpenPRs accounting soundness (#23, #24, #26).
; 1. Changing head branch OR base branch at the same key NEVER inherits stale PRURL or stale
;    pr_opened status onto a pr_local_branch upsert, and opening a PR returns newly_opened = true.
; 2. Re-upserting the SAME (head, base) branch across ANY pack switch preserves pr_opened and
;    PRURL (never downgrades to pr_local_branch or drops CountOpenedPRs), while verification trust
;    (tracked_pr_matches_context) remains strictly pack-bound.
; 3. Modeled PR-map gate transition (all distinct pack pairs p1 != p2): Pass 1 opens gate PR at
;    (install_gate_step_key p1, install_gate_branch p1); Pass 2 derives already_opened directly
;    from the PR map for (install_gate_step_key p2, install_gate_branch p2) => false => defers
;    under max_open_prs = 1.
; 4. Modeled 3-pass cross-repo exploit prevention (#24): Pass 1 opens repo_a (cum=1); Pass 2
;    re-verifies repo_a locally on the same branch under a different pack => status stays pr_opened
;    and cum stays 1; Pass 3 derives already_opened for distinct repo_b from the PR map => false
;    => MUST defer under max_open_prs = 1!
(push)
(declare-const prev_existed Bool)
(declare-const prev_head_nonempty Bool)
(declare-const req_head_nonempty Bool)
(declare-const heads_equal Bool)
(declare-const prev_base_nonempty Bool)
(declare-const req_base_nonempty Bool)
(declare-const bases_equal Bool)
(declare-const prev_status FleetPRStatus)
(declare-const req_status FleetPRStatus)
(declare-const prev_has_url Bool)
(declare-const req_has_url Bool)
(declare-const origin_matches Bool)
(declare-const p1 PackID)
(declare-const p2 PackID)
(declare-const repo_a Int)
(declare-const repo_b Int)

(define-fun same_br () Bool
  (upsert_same_branch prev_head_nonempty req_head_nonempty heads_equal
                      prev_base_nonempty req_base_nonempty bases_equal))

(define-fun eff_st () FleetPRStatus
  (upsert_effective_status prev_existed same_br prev_status req_status))

(define-fun inh_url () Bool
  (upsert_inherits_prev_url prev_existed same_br origin_matches prev_status req_status prev_has_url req_has_url))

(define-fun newly () Bool
  (upsert_pr_newly_opened prev_existed same_br prev_status req_status))

; Modeled gate PR map transition: empty -> Pass 1 opens gate for p1 -> Pass 2 queries gate for p2.
(define-fun k1 () FleetGateKey (install_gate_step_key p1))
(define-fun b1 () FleetGateBranch (install_gate_branch p1))
(define-fun k2 () FleetGateKey (install_gate_step_key p2))
(define-fun b2 () FleetGateBranch (install_gate_branch p2))

(define-fun gate_exists_0 () (Array FleetGateKey Bool)
  ((as const (Array FleetGateKey Bool)) false))
(define-fun gate_status_0 () (Array FleetGateKey FleetPRStatus)
  ((as const (Array FleetGateKey FleetPRStatus)) pr_local_branch))
(define-fun gate_branch_0 () (Array FleetGateKey FleetGateBranch)
  ((as const (Array FleetGateKey FleetGateBranch)) gate_branch_pqc))

(define-fun gate_newly_p1 () Bool
  (upsert_pr_newly_opened (select gate_exists_0 k1) false (select gate_status_0 k1) pr_opened))
(define-fun gate_cum_1 () Int
  (upsert_next_opened_count 0 (select gate_exists_0 k1) false (select gate_status_0 k1) pr_opened))
(define-fun gate_exists_1 () (Array FleetGateKey Bool)
  (store gate_exists_0 k1 true))
(define-fun gate_status_1 () (Array FleetGateKey FleetPRStatus)
  (store gate_status_0 k1 (upsert_effective_status (select gate_exists_0 k1) false (select gate_status_0 k1) pr_opened)))
(define-fun gate_branch_1 () (Array FleetGateKey FleetGateBranch)
  (store gate_branch_0 k1 b1))

(define-fun gate_already_opened_p2 () Bool
  (and (select gate_exists_1 k2)
       (= (select gate_status_1 k2) pr_opened)
       (= (select gate_branch_1 k2) b2)))

; Modeled 3-pass cross-repo step PR map transition (#24):
; Pass 1 opens repo_a; Pass 2 upserts repo_a locally on the same branch (new pack);
; Pass 3 attempts distinct repo_b under max_open_prs = 1.
(define-fun step_exists_0 () (Array Int Bool)
  ((as const (Array Int Bool)) false))
(define-fun step_status_0 () (Array Int FleetPRStatus)
  ((as const (Array Int FleetPRStatus)) pr_local_branch))

(define-fun step_st_a1 () FleetPRStatus
  (upsert_effective_status (select step_exists_0 repo_a) false (select step_status_0 repo_a) pr_opened))
(define-fun step_exists_1 () (Array Int Bool)
  (store step_exists_0 repo_a true))
(define-fun step_status_1 () (Array Int FleetPRStatus)
  (store step_status_0 repo_a step_st_a1))

(define-fun step_st_a2 () FleetPRStatus
  (upsert_effective_status (select step_exists_1 repo_a) true (select step_status_1 repo_a) pr_local_branch))
(define-fun step_status_2 () (Array Int FleetPRStatus)
  (store step_status_1 repo_a step_st_a2))
(define-fun step_cum_2 () Int
  (ite (= (select step_status_2 repo_a) pr_opened) 1 0))
(define-fun step_already_opened_b () Bool
  (and (select step_exists_1 repo_b)
       (= (select step_status_2 repo_b) pr_opened)))

(assert (not
  (and
    ; Head branch mismatch forbids inheriting status or URL and forces newly_opened on pr_opened.
    (=> (and prev_existed prev_head_nonempty req_head_nonempty (not heads_equal))
        (and (not same_br)
             (not inh_url)
             (= eff_st req_status)
             (= newly (= req_status pr_opened))))
    ; Base branch mismatch forbids inheriting status or URL and forces newly_opened on pr_opened.
    (=> (and prev_existed prev_base_nonempty req_base_nonempty (not bases_equal))
        (and (not same_br)
             (not inh_url)
             (= eff_st req_status)
             (= newly (= req_status pr_opened))))
    ; Same (head, base) branch preserves pr_opened and PRURL across pack switches,
    ; while a pr_local_branch upsert never inherits stale PRURL from a non-opened prior record.
    (=> (and prev_existed same_br origin_matches (= prev_status pr_opened) (= req_status pr_local_branch))
        (and (= eff_st pr_opened)
             (=> prev_has_url (or req_has_url inh_url))
             (not newly)))
    (=> (and (= req_status pr_local_branch) (not (= prev_status pr_opened)))
        (not inh_url))
    (=> (and prev_existed same_br (= prev_status pr_opened) (= req_status pr_opened))
        (not newly))
    ; Modeled gate PR-map transition across ALL distinct pack pairs (p1 != p2):
    ; Pass 1 opens gate for p1 (cum=1); Pass 2 queries distinct gate key/branch for p2 =>
    ; map-derived already_opened = false => MUST defer under max_open_prs = 1!
    (=> (not (= (effective_pack p1) (effective_pack p2)))
        (and gate_newly_p1
             (= gate_cum_1 1)
             (not (= k1 k2))
             (not (= b1 b2))
             (not gate_already_opened_p2)
             (not (fleet_can_execute_action 0 0 false 0 0 1 gate_cum_1 0 0 0 1 false true gate_already_opened_p2))))
    ; Modeled 3-pass cross-repo #24 exploit prevention:
    (=> (not (= repo_a repo_b))
        (and (= step_st_a1 pr_opened)
             (= step_st_a2 pr_opened)
             (= step_cum_2 1)
             (not step_already_opened_b)
             (not (fleet_can_execute_action 0 0 false 0 0 1 step_cum_2 0 0 0 1 true true step_already_opened_b)))))))
(echo "OBLIGATION:proof_6e")
(check-sat)
(pop)

; =============================================================================
; THEOREM 7: Pluggable Rule Pack Algebra & Migration Verification Preservation,
;            Per-Control Hardening PR Gate Monotonicity, and Faithful Live
;            Exposure Drift Soundness
; Source: internal/model/types.go (PackID, PackID.Includes, ExposureClass),
;         internal/policy/policy.go (EffectivePack, AuditScopeKey),
;         internal/migrate/verify.go (verificationPolicyForStep, validateStepPackCompatibility),
;         internal/diffgate/diffgate.go (per-control hardening posture regression gate),
;         internal/probe/exposure.go (exposureStrictnessRank, exposureLayerStrictnessRank,
;                                     shouldPreferDiscovered, DiffExposure)
; =============================================================================

; Target transport/protocol kinds from internal/probe/probe.go
(declare-datatype ProbeTargetKind (
  (kind_tls)
  (kind_ssh)
  (kind_jwks)
  (kind_oidc)
))

; Declared endpoint exposure classification from internal/model/types.go
(declare-datatype ExposureClass (
  (exp_unknown)
  (exp_public)
  (exp_private)
))

; Exposure enforcement layer from internal/probe/exposure.go
(declare-datatype ExposureLayer (
  (layer_unset)
  (layer_transport)
  (layer_http_acl)
))

; Live probe network vantage from internal/probe/exposure.go
(declare-datatype ProbeVantage (
  (vantage_unset)
  (vantage_external)
  (vantage_internal)
))

; Exposure drift audit outcome
(declare-datatype DriftOutcome (
  (drift_none)
  (drift_confirmed)
  (drift_needs_validation)
))

(define-fun effective_layer ((l ExposureLayer)) ExposureLayer
  (ite (= l layer_unset) layer_transport l))

(define-fun effective_vantage ((v ProbeVantage)) ProbeVantage
  (ite (= v vantage_unset) vantage_external v))

(define-fun exposure_rank ((e ExposureClass)) Int
  (ite (= e exp_private) 3
  (ite (= e exp_public) 2
       1)))

(define-fun layer_rank ((l ExposureLayer)) Int
  (let ((el (effective_layer l)))
    (ite (= el layer_transport) 2 1)))

(define-fun prefer_first_exposure
  ((e1 ExposureClass) (l1 ExposureLayer) (e2 ExposureClass) (l2 ExposureLayer)) Bool
  (or (> (exposure_rank e1) (exposure_rank e2))
      (and (= (exposure_rank e1) (exposure_rank e2))
           (ite (= e1 exp_private)
                (>= (layer_rank l1) (layer_rank l2))
                true))))

(define-fun merge_exposure_class
  ((e1 ExposureClass) (l1 ExposureLayer) (e2 ExposureClass) (l2 ExposureLayer)) ExposureClass
  (ite (prefer_first_exposure e1 l1 e2 l2) e1 e2))

(define-fun merge_exposure_layer
  ((e1 ExposureClass) (l1 ExposureLayer) (e2 ExposureClass) (l2 ExposureLayer)) ExposureLayer
  (ite (prefer_first_exposure e1 l1 e2 l2) (effective_layer l1) (effective_layer l2)))

; Models internal/migrate/verify.go:verificationPolicyForStep
(define-fun verify_step_pack ((run_pack PackID) (step_needs_hardening Bool)) PackID
  (pack_union (pack_union run_pack pack_pqc)
              (ite step_needs_hardening pack_hardening pack_pqc)))

; Models internal/migrate/verify.go:validateStepPackCompatibility
(define-fun step_pack_compatible
  ((run_pack PackID) (step_needs_pqc Bool) (step_needs_hardening Bool)) Bool
  (and (=> step_needs_hardening (pack_includes run_pack pack_hardening))
       (=> step_needs_pqc (pack_includes run_pack pack_pqc))))

; Context 7: Reachability witness confirming pack union and compatibility states are satisfiable.
(push)
(echo "OBLIGATION:ctx_7_pack_hardening_witnesses")
(assert (and
  (pack_includes pack_all pack_hardening)
  (pack_includes pack_all pack_pqc)
  (= (verify_step_pack pack_pqc true) pack_all)
  (step_pack_compatible pack_all true true)))
(check-sat)
(pop)

; Proof 7a: Pack Resolution (PackUnset -> PackPQC), Union Semilattice, Rule Partition
;           Completeness, and B9 Migration Verification Pack Preservation.
(push)
(declare-const a PackID)
(declare-const b PackID)
(declare-const c PackID)
(declare-const target PackID)
(declare-const run_pack PackID)
(declare-const step_needs_pqc Bool)
(declare-const step_needs_hardening Bool)
(declare-const pqc_rule_fires Bool)
(declare-const hard_rule_fires Bool)

(define-fun pqc_enabled ((p PackID)) Bool
  (and (pack_includes p pack_pqc) pqc_rule_fires))

(define-fun hard_enabled ((p PackID)) Bool
  (and (pack_includes p pack_hardening) hard_rule_fires))

(assert (not
  (and
    ; PackUnset resolves identically to PackPQC across pack_includes and pack_union.
    (= (pack_includes pack_unset target) (pack_includes pack_pqc target))
    (= (pack_union pack_unset a) (pack_union pack_pqc a))
    ; Algebraic semilattice laws for pack_union over effective packs.
    (= (pack_union a b) (pack_union b a))
    (= (pack_union (pack_union a b) c) (pack_union a (pack_union b c)))
    (= (pack_union a a) (effective_pack a))
    (= (pack_union pack_all a) pack_all)
    ; Homomorphism on atomic packs: pack_includes(pack_union(a, b), t) <=> pack_includes(a, t) || pack_includes(b, t).
    (=> (or (= target pack_pqc) (= target pack_hardening))
        (= (pack_includes (pack_union a b) target)
           (or (pack_includes a target) (pack_includes b target))))
    ; Composite pack_all is included iff BOTH atomic packs are included.
    (= (pack_includes (pack_union a b) pack_all)
       (and (pack_includes (pack_union a b) pack_pqc)
            (pack_includes (pack_union a b) pack_hardening)))
    ; Disjoint partition & exact union completeness.
    (= (pqc_enabled pack_all) (or (pqc_enabled pack_pqc) (pqc_enabled pack_hardening)))
    (= (hard_enabled pack_all) (or (hard_enabled pack_pqc) (hard_enabled pack_hardening)))
    (not (hard_enabled pack_unset))
    (not (hard_enabled pack_pqc))
    (not (pqc_enabled pack_hardening))
    ; B9: verificationPolicyForStep ALWAYS preserves PQC and includes both run_pack and step hardening.
    (pack_includes (verify_step_pack run_pack step_needs_hardening) pack_pqc)
    (=> (pack_includes run_pack pack_hardening)
        (pack_includes (verify_step_pack run_pack step_needs_hardening) pack_hardening))
    (=> step_needs_hardening
        (= (verify_step_pack run_pack step_needs_hardening) pack_all))
    ; B9: incompatible run_pack / step requirements are rejected.
    (=> (and step_needs_hardening (= (effective_pack run_pack) pack_pqc))
        (not (step_pack_compatible run_pack step_needs_pqc step_needs_hardening)))
    (=> (and step_needs_pqc (= (effective_pack run_pack) pack_hardening))
        (not (step_pack_compatible run_pack step_needs_pqc step_needs_hardening))))))
(echo "OBLIGATION:proof_7a")
(check-sat)
(pop)

; Multi-control hardening posture per file (models B7 per-control-key diffing:
; two distinct controls per pillar so removing one while the other remains STILL fails!).
(define-fun controls_retained
  ((b_waf1 Bool) (b_waf2 Bool) (h_waf1 Bool) (h_waf2 Bool)
   (b_auth1 Bool) (b_auth2 Bool) (h_auth1 Bool) (h_auth2 Bool)
   (b_api1 Bool) (b_api2 Bool) (h_api1 Bool) (h_api2 Bool)) Bool
  (and (=> b_waf1 h_waf1)
       (=> b_waf2 h_waf2)
       (=> b_auth1 h_auth1)
       (=> b_auth2 h_auth2)
       (=> b_api1 h_api1)
       (=> b_api2 h_api2)))

(define-fun hardening_gate_fails_v2
  ((p PackID)
   (b_waf1 Bool) (b_waf2 Bool) (h_waf1 Bool) (h_waf2 Bool)
   (b_auth1 Bool) (b_auth2 Bool) (h_auth1 Bool) (h_auth2 Bool)
   (b_api1 Bool) (b_api2 Bool) (h_api1 Bool) (h_api2 Bool)
   (new_finding Bool) (base_waived Bool) (new_exempt_added Bool)) Bool
  (and (pack_includes p pack_hardening)
       (or (not (controls_retained b_waf1 b_waf2 h_waf1 h_waf2
                                   b_auth1 b_auth2 h_auth1 h_auth2
                                   b_api1 b_api2 h_api1 h_api2))
           (and new_finding (not base_waived))
           new_exempt_added)))

; Proof 7b: Per-Control Hardening PR Gate Monotonicity, Composition Transitivity,
;           Waiver/Exemption Trust Boundary, and PQC Isolation.
(push)
(declare-const p PackID)
(declare-const b_waf1 Bool) (declare-const b_waf2 Bool)
(declare-const m_waf1 Bool) (declare-const m_waf2 Bool)
(declare-const h_waf1 Bool) (declare-const h_waf2 Bool)
(declare-const b_auth1 Bool) (declare-const b_auth2 Bool)
(declare-const m_auth1 Bool) (declare-const m_auth2 Bool)
(declare-const h_auth1 Bool) (declare-const h_auth2 Bool)
(declare-const b_api1 Bool) (declare-const b_api2 Bool)
(declare-const m_api1 Bool) (declare-const m_api2 Bool)
(declare-const h_api1 Bool) (declare-const h_api2 Bool)
(declare-const new_finding Bool)
(declare-const base_waived Bool)
(declare-const new_exempt_added Bool)

(define-fun gate_fails () Bool
  (hardening_gate_fails_v2 p
    b_waf1 b_waf2 h_waf1 h_waf2
    b_auth1 b_auth2 h_auth1 h_auth2
    b_api1 b_api2 h_api1 h_api2
    new_finding base_waived new_exempt_added))

(assert (not
  (and
    ; B7: Removing control 1 while control 2 remains intact STILL fails under hardening/all.
    (=> (and (pack_includes p pack_hardening) b_auth1 b_auth2 (not h_auth1) h_auth2)
        gate_fails)
    (=> (and (pack_includes p pack_hardening) b_waf1 b_waf2 (not h_waf1) h_waf2)
        gate_fails)
    ; Adding an inline exemption in head fails even when base_waived is true.
    (=> (and (pack_includes p pack_hardening) new_exempt_added)
        gate_fails)
    ; Purely additive hardening changes (all controls retained, no new unwaived findings/exemptions) pass.
    (=> (and (controls_retained b_waf1 b_waf2 h_waf1 h_waf2
                                b_auth1 b_auth2 h_auth1 h_auth2
                                b_api1 b_api2 h_api1 h_api2)
             (not (and new_finding (not base_waived)))
             (not new_exempt_added))
        (not gate_fails))
    ; Transitivity across stacked PRs: if base -> mid and mid -> head retain all controls, base -> head does too.
    (=> (and (controls_retained b_waf1 b_waf2 m_waf1 m_waf2
                                b_auth1 b_auth2 m_auth1 m_auth2
                                b_api1 b_api2 m_api1 m_api2)
             (controls_retained m_waf1 m_waf2 h_waf1 h_waf2
                                m_auth1 m_auth2 h_auth1 h_auth2
                                m_api1 m_api2 h_api1 h_api2))
        (controls_retained b_waf1 b_waf2 h_waf1 h_waf2
                           b_auth1 b_auth2 h_auth1 h_auth2
                           b_api1 b_api2 h_api1 h_api2))
    ; Pack isolation: pack_pqc and pack_unset never trigger hardening gate regressions.
    (=> (= (effective_pack p) pack_pqc)
        (not gate_fails)))))
(echo "OBLIGATION:proof_7b")
(check-sat)
(pop)

; Faithful model of internal/probe/exposure.go:168-265 (DiffExposure)
(define-fun exposure_cleartext_tls
  ((p PackID) (kind ProbeTargetKind)
   (tcp_connected Bool) (cleartext_observed Bool)
   (tls_reachable Bool) (tls_version_empty Bool)) Bool
  (and (pack_includes p pack_hardening)
       (= kind kind_tls)
       (or (and tcp_connected cleartext_observed)
           (and tls_reachable tls_version_empty))))

(define-fun exposure_is_ext_transport_private
  ((has_discovered Bool) (declared ExposureClass)
   (layer ExposureLayer) (vantage ProbeVantage)) Bool
  (and has_discovered
       (= declared exp_private)
       (= (effective_layer layer) layer_transport)
       (= (effective_vantage vantage) vantage_external)))

(define-fun exposure_cleartext_jwks
  ((p PackID) (kind ProbeTargetKind)
   (transport_reachable Bool) (has_http_url Bool)) Bool
  (and (pack_includes p pack_hardening)
       transport_reachable
       (or (= kind kind_jwks) (= kind kind_oidc))
       has_http_url))

(define-fun exposure_drift_outcome
  ((p PackID) (kind ProbeTargetKind)
   (has_discovered Bool) (declared ExposureClass) (layer ExposureLayer) (vantage ProbeVantage)
   (tls_reachable Bool) (tcp_connected Bool) (cleartext_observed Bool) (tls_version_empty Bool)
   (has_http_url Bool) (probe_incomplete Bool) (remote_is_nonpublic_priv_ip Bool)) DriftOutcome
  (let ((transport_reachable (or tls_reachable tcp_connected))
        (ext_priv (exposure_is_ext_transport_private has_discovered declared layer vantage)))
    (ite (not (pack_includes p pack_hardening))
         drift_none
    (ite (or (exposure_cleartext_tls p kind tcp_connected cleartext_observed tls_reachable tls_version_empty)
             (exposure_cleartext_jwks p kind transport_reachable has_http_url)
             (and transport_reachable ext_priv (not remote_is_nonpublic_priv_ip)))
         drift_confirmed
    (ite (or probe_incomplete
             (and ext_priv transport_reachable remote_is_nonpublic_priv_ip))
         drift_needs_validation
         drift_none)))))

; Proof 7c: Faithful Live Exposure Drift Decision Logic & (ExposureClass, ExposureLayer) Lattice.
(push)
(declare-const p PackID)
(declare-const kind ProbeTargetKind)
(declare-const has_discovered Bool)
(declare-const declared ExposureClass)
(declare-const layer ExposureLayer)
(declare-const vantage ProbeVantage)
(declare-const tls_reachable Bool)
(declare-const tcp_connected Bool)
(declare-const cleartext_observed Bool)
(declare-const tls_version_empty Bool)
(declare-const has_http_url Bool)
(declare-const probe_incomplete Bool)
(declare-const remote_is_nonpublic_priv_ip Bool)

(declare-const e1 ExposureClass) (declare-const l1 ExposureLayer)
(declare-const e2 ExposureClass) (declare-const l2 ExposureLayer)
(declare-const e3 ExposureClass) (declare-const l3 ExposureLayer)

(define-fun outcome () DriftOutcome
  (exposure_drift_outcome p kind has_discovered declared layer vantage
                          tls_reachable tcp_connected cleartext_observed tls_version_empty
                          has_http_url probe_incomplete remote_is_nonpublic_priv_ip))

(assert (not
  (and
    ; 1. Cleartext TLS fires independently of TLS handshake reachability AND independently of vantage.
    (=> (and (pack_includes p pack_hardening) (= kind kind_tls)
             tcp_connected cleartext_observed (not tls_reachable))
        (= outcome drift_confirmed))
    ; 2. Transport reachability (even when TLS cert verification fails => tls_reachable=false)
    ;    on external declared-private transport endpoint NEVER silently returns drift_none:
    ;    public remote IP => drift_confirmed, non-public private IP => drift_needs_validation (unless cleartext).
    (=> (and (pack_includes p pack_hardening) has_discovered (= declared exp_private)
             (= (effective_layer layer) layer_transport)
             (= (effective_vantage vantage) vantage_external)
             tcp_connected (not tls_reachable) (not remote_is_nonpublic_priv_ip))
        (= outcome drift_confirmed))
    (=> (and (pack_includes p pack_hardening) has_discovered (= declared exp_private)
             (= (effective_layer layer) layer_transport)
             (= (effective_vantage vantage) vantage_external)
             tcp_connected remote_is_nonpublic_priv_ip
             (not (exposure_cleartext_tls p kind tcp_connected cleartext_observed tls_reachable tls_version_empty))
             (not (exposure_cleartext_jwks p kind true has_http_url)))
        (= outcome drift_needs_validation))
    ; 3. Strengthened fail-closed incomplete probe (#19): any context deadline/cancellation
    ;    (probe_incomplete = true) under hardening NEVER silently returns drift_none, regardless
    ;    of declared exposure, layer, vantage, or partial TCP connect; emits drift_needs_validation
    ;    whenever no stronger drift_confirmed already fired.
    (=> (and (pack_includes p pack_hardening) probe_incomplete)
        (not (= outcome drift_none)))
    (=> (and (pack_includes p pack_hardening) probe_incomplete
             (not (exposure_cleartext_tls p kind tcp_connected cleartext_observed tls_reachable tls_version_empty))
             (not (exposure_cleartext_jwks p kind (or tls_reachable tcp_connected) has_http_url))
             (not (and (or tls_reachable tcp_connected)
                       (exposure_is_ext_transport_private has_discovered declared layer vantage)
                       (not remote_is_nonpublic_priv_ip))))
        (= outcome drift_needs_validation))
    ; 4. Completed HTTP-ACL declarations and internal vantage probes NEVER trigger shadow-public
    ;    drift without cleartext exposure.
    (=> (and (or (= layer layer_http_acl) (= vantage vantage_internal))
             (not probe_incomplete)
             (not (exposure_cleartext_tls p kind tcp_connected cleartext_observed tls_reachable tls_version_empty))
             (not (exposure_cleartext_jwks p kind (or tls_reachable tcp_connected) has_http_url)))
        (= outcome drift_none))
    ; 5. Defaulting equivalence: pack_unset == pack_pqc (always drift_none),
    ;    vantage_unset == vantage_external, layer_unset == layer_transport.
    (= (exposure_drift_outcome pack_unset kind has_discovered declared layer vantage
                               tls_reachable tcp_connected cleartext_observed tls_version_empty
                               has_http_url probe_incomplete remote_is_nonpublic_priv_ip)
       drift_none)
    (= (exposure_drift_outcome pack_pqc kind has_discovered declared layer vantage
                               tls_reachable tcp_connected cleartext_observed tls_version_empty
                               has_http_url probe_incomplete remote_is_nonpublic_priv_ip)
       drift_none)
    (= (exposure_drift_outcome p kind has_discovered declared layer vantage_unset
                               tls_reachable tcp_connected cleartext_observed tls_version_empty
                               has_http_url probe_incomplete remote_is_nonpublic_priv_ip)
       (exposure_drift_outcome p kind has_discovered declared layer vantage_external
                               tls_reachable tcp_connected cleartext_observed tls_version_empty
                               has_http_url probe_incomplete remote_is_nonpublic_priv_ip))
    (= (exposure_drift_outcome p kind has_discovered declared layer_unset vantage
                               tls_reachable tcp_connected cleartext_observed tls_version_empty
                               has_http_url probe_incomplete remote_is_nonpublic_priv_ip)
       (exposure_drift_outcome p kind has_discovered declared layer_transport vantage
                               tls_reachable tcp_connected cleartext_observed tls_version_empty
                               has_http_url probe_incomplete remote_is_nonpublic_priv_ip))
    ; 6. Dedup precedence lattice over (ExposureClass, ExposureLayer):
    ;    (exp_private, layer_transport) is the unique absorbing top element, and class merge is
    ;    associative, commutative, and idempotent.
    (= (merge_exposure_class exp_private layer_transport e1 l1) exp_private)
    (= (merge_exposure_layer exp_private layer_transport e1 l1) layer_transport)
    (= (merge_exposure_class e1 l1 exp_private layer_transport) exp_private)
    (= (merge_exposure_layer e1 l1 exp_private layer_transport) layer_transport)
    (= (merge_exposure_class e1 l1 e2 l2) (merge_exposure_class e2 l2 e1 l1))
    (= (merge_exposure_class (merge_exposure_class e1 l1 e2 l2) (merge_exposure_layer e1 l1 e2 l2) e3 l3)
       (merge_exposure_class e1 l1 (merge_exposure_class e2 l2 e3 l3) (merge_exposure_layer e2 l2 e3 l3)))
    (= (merge_exposure_class e1 l1 e1 l1) e1)
    (= (merge_exposure_layer e1 l1 e1 l1) (effective_layer l1)))))
(echo "OBLIGATION:proof_7c")
(check-sat)
(pop)

; =============================================================================
; THEOREM 8b: Receipt Epistemic Separation, Acceptance Rule, and
;             Anti-Drift Specification Monotonicity
; Source: internal/receipt/verify.go (EvaluateAcceptance, EvaluateScopeCompleteness,
;                                     VerifyIntegrity),
;         internal/receipt/sign.go (VerifySignature),
;         internal/receipt/antidrift.go (CompareRequiredManifests,
;                                        CompareFormalObligationsTSV,
;                                        CheckProtectedSpecPaths)
; =============================================================================

; Receipt integrity verification status from internal/receipt/verify.go
(declare-datatype ReceiptIntegrity (
  (ri_valid)
  (ri_invalid)
))

; Receipt epistemic provenance class from internal/model/types.go
(declare-datatype ReceiptProvenance (
  (rp_verified)
  (rp_observed)
  (rp_asserted)
))

; Receipt git revision binding status from internal/receipt/verify.go
(declare-datatype ReceiptGitBinding (
  (rgb_valid)
  (rgb_invalid)
  (rgb_not_checked)
))

; Receipt deterministic/environmental replay status from internal/receipt/verify.go
(declare-datatype ReceiptReplay (
  (rr_matched)
  (rr_mismatch)
  (rr_not_performed)
  (rr_env_skipped)
))

; Receipt required check/obligation/target scope status from internal/receipt/verify.go
(declare-datatype ReceiptScope (
  (rs_complete)
  (rs_narrowed)
  (rs_overridden)
  (rs_manifest_unmet)
  (rs_not_checked)
))

; Receipt trusted producer status from internal/receipt/verify.go
(declare-datatype ReceiptProducer (
  (rprod_verified)
  (rprod_not_established)
))

; Receipt verification verdict from internal/model/types.go
(declare-datatype ReceiptVerdict (
  (rv_passed)
  (rv_failed)
  (rv_review_required)
))

; Receipt manifest policy classification from internal/receipt/antidrift.go
(declare-datatype ReceiptPolicy (
  (rpol_unset)
  (rpol_nsa_hybrid_2026)
  (rpol_quantum_leap_2027)
  (rpol_cnsa_2_0)
  (rpol_custom_a)
  (rpol_custom_b)
))

(define-fun receipt_policy_rank ((p ReceiptPolicy)) Int
  (ite (= p rpol_nsa_hybrid_2026) 1
  (ite (= p rpol_quantum_leap_2027) 2
  (ite (= p rpol_cnsa_2_0) 3
       0))))

(define-fun receipt_policy_not_weakened ((base_pol ReceiptPolicy) (head_pol ReceiptPolicy)) Bool
  (=> (not (= base_pol rpol_unset))
      (and (not (= head_pol rpol_unset))
           (ite (> (receipt_policy_rank base_pol) 0)
                (and (> (receipt_policy_rank head_pol) 0)
                     (>= (receipt_policy_rank head_pol) (receipt_policy_rank base_pol)))
                (= head_pol base_pol)))))

; Models internal/receipt/verify.go:EvaluateAcceptance
(define-fun receipt_change_accepted
  ((integrity ReceiptIntegrity)
   (provenance ReceiptProvenance)
   (verdict ReceiptVerdict)
   (all_checks_satisfied Bool)
   (git_binding ReceiptGitBinding)
   (scope ReceiptScope)
   (no_spec_drift Bool)
   (challenger_ok Bool)
   (replay ReceiptReplay)
   (det_replay_matched Bool)
   (allow_env_skip Bool)
   (producer ReceiptProducer)
   (signature_present Bool)
   (require_signature Bool)
   (has_smt_cert Bool)) Bool
  (and
    (= integrity ri_valid)
    (= provenance rp_verified)
    (= verdict rv_passed)
    all_checks_satisfied
    (not (= git_binding rgb_invalid))
    (not (= replay rr_mismatch))
    (= scope rs_complete)
    no_spec_drift
    challenger_ok
    (=> signature_present (= producer rprod_verified))
    (=> require_signature (and signature_present (= producer rprod_verified)))
    (=> signature_present (= git_binding rgb_valid))
    (or (= replay rr_matched)
        (and (not has_smt_cert) (= replay rr_env_skipped) allow_env_skip det_replay_matched)
        (and signature_present (= producer rprod_verified)))))

; Verification binds the signature to the canonical receipt ID and the configured key.
; Ed25519 verification for that exact pair is an input to this model.
(define-fun receipt_signature_producer
  ((integrity ReceiptIntegrity)
   (signature_present Bool)
   (format_valid Bool)
   (trusted_key_matches Bool)
   (signature_valid_for_receipt Bool)) ReceiptProducer
  (ite (and (= integrity ri_valid) signature_present format_valid
            trusted_key_matches signature_valid_for_receipt)
       rprod_verified
       rprod_not_established))

; Models internal/receipt/antidrift.go:CompareRequiredManifests + CompareFormalObligationsTSV
(define-fun spec_antidrift_ok
  ((base_manifest_exists Bool)
   (base_manifest_valid Bool)
   (head_manifest_present Bool)
   (head_manifest_valid Bool)
   (checks_retained Bool)
   (obligations_retained Bool)
   (protected_paths_retained Bool)
   (base_policy ReceiptPolicy)
   (head_policy ReceiptPolicy)
   (base_pack PackID)
   (head_pack PackID)
   (base_allow_scope_override Bool)
   (head_allow_scope_override Bool)
   (base_allow_env_skip Bool)
   (head_allow_env_skip Bool)
   (base_tsv_exists Bool)
   (base_tsv_valid Bool)
   (head_tsv_present Bool)
   (head_tsv_valid Bool)
   (tsv_ids_retained Bool)
   (tsv_kinds_not_weakened Bool)
   (tsv_expected_not_weakened Bool)) Bool
  (and
    (=> (and (not base_manifest_exists) head_manifest_present)
        head_manifest_valid)
    (=> base_manifest_exists
        (and base_manifest_valid
             head_manifest_present
             head_manifest_valid
             checks_retained
             obligations_retained
             protected_paths_retained
             (receipt_policy_not_weakened base_policy head_policy)
             (=> (not (= base_pack pack_unset))
                 (and (not (= head_pack pack_unset))
                      (pack_includes head_pack base_pack)))
             (=> (not base_allow_scope_override)
                 (not head_allow_scope_override))
             (=> (not base_allow_env_skip)
                 (not head_allow_env_skip))))
    (=> (and (not base_tsv_exists) head_tsv_present)
        head_tsv_valid)
    (=> base_tsv_exists
        (and base_tsv_valid
             head_tsv_present
             head_tsv_valid
             tsv_ids_retained
             tsv_kinds_not_weakened
             tsv_expected_not_weakened))))

; Context 8b: Reachability witness confirming receipt acceptance and anti-drift
;             monotonicity are simultaneously satisfiable (and that weakening/mismatch fails).
(push)
(assert (and
  (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_valid rs_complete true true
    rr_matched true false rprod_not_established false false false)
  (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_not_checked rs_complete true true
    rr_env_skipped true true rprod_not_established false false false)
  (not (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_valid rs_complete true true
    rr_env_skipped true true rprod_not_established false false true))
  (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_valid rs_complete true true
    rr_not_performed false false
    (receipt_signature_producer ri_valid true true true true) true true false)
  (not (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_valid rs_complete true true
    rr_mismatch false false rprod_verified true false false))
  (not (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_valid rs_overridden true true
    rr_matched true false rprod_verified true false false))
  (not (receipt_change_accepted
    ri_valid rp_verified rv_passed true rgb_valid rs_manifest_unmet true true
    rr_matched true false rprod_verified true false false))
  (spec_antidrift_ok
    true true true true true true true
    rpol_nsa_hybrid_2026 rpol_cnsa_2_0
    pack_pqc pack_all true false true false
    true true true true true true true)
  (not (spec_antidrift_ok
    true true true true true true true
    rpol_cnsa_2_0 rpol_nsa_hybrid_2026
    pack_pqc pack_pqc false false false false
    true true true true true true true))
  (not (spec_antidrift_ok
    true true true true true true true
    rpol_cnsa_2_0 rpol_cnsa_2_0
    pack_pqc pack_unset false false false false
    true true true true true true true))))
(echo "OBLIGATION:ctx_8b_receipt_witness")
(check-sat)
(pop)

; Proof 8b-1: Receipt Epistemic Separation & Acceptance Soundness.
; Proves over all inputs that acceptance implies every required precondition,
; and that asserted/observed provenance, non-passing verdicts, incomplete scope,
; invalid integrity/git-binding, spec drift, bad challenger, unsatisfied checks,
; active replay mismatch (even with a verified trusted producer), self-hashed
; un-replayed unsigned receipts, and disallowed or deterministically unmatched
; environmental skips (without trusted producer) are NEVER accepted.
(push)
(declare-const integrity ReceiptIntegrity)
(declare-const provenance ReceiptProvenance)
(declare-const verdict ReceiptVerdict)
(declare-const all_checks_satisfied Bool)
(declare-const git_binding ReceiptGitBinding)
(declare-const scope ReceiptScope)
(declare-const no_spec_drift Bool)
(declare-const challenger_ok Bool)
(declare-const replay ReceiptReplay)
(declare-const det_replay_matched Bool)
(declare-const allow_env_skip Bool)
(declare-const producer ReceiptProducer)
(declare-const signature_present Bool)
(declare-const require_signature Bool)
(declare-const has_smt_cert Bool)

(define-fun accepted () Bool
  (receipt_change_accepted integrity provenance verdict all_checks_satisfied
                           git_binding scope no_spec_drift challenger_ok
                           replay det_replay_matched allow_env_skip producer signature_present
                           require_signature has_smt_cert))

(assert (not
  (and
    ; 1. Acceptance implies EVERY required precondition holds.
    (=> accepted
        (and (= integrity ri_valid)
             (= provenance rp_verified)
             (= verdict rv_passed)
             all_checks_satisfied
             (not (= git_binding rgb_invalid))
             (not (= replay rr_mismatch))
             (= scope rs_complete)
             no_spec_drift
             challenger_ok
             (=> signature_present (= producer rprod_verified))
             (=> require_signature (and signature_present (= producer rprod_verified)))
             (=> signature_present (= git_binding rgb_valid))
             (or (= replay rr_matched)
                 (and (not has_smt_cert) (= replay rr_env_skipped) allow_env_skip det_replay_matched)
                 (and signature_present (= producer rprod_verified)))))
    ; 2. Epistemic separation: asserted or observed provenance NEVER yields acceptance.
    (=> (or (= provenance rp_asserted) (= provenance rp_observed))
        (not accepted))
    ; 3. Non-passing verdicts NEVER yield acceptance.
    (=> (or (= verdict rv_failed) (= verdict rv_review_required))
        (not accepted))
    ; 4. Incomplete scope (narrowed, overridden, manifest_unmet, or unchecked) NEVER yields acceptance.
    (=> (or (= scope rs_narrowed)
            (= scope rs_overridden)
            (= scope rs_manifest_unmet)
            (= scope rs_not_checked))
        (not accepted))
    ; 5. Invalid integrity, invalid git binding, spec drift, bad challenger,
    ;    or unsatisfied checks/obligations NEVER yield acceptance.
    (=> (= integrity ri_invalid) (not accepted))
    (=> (= git_binding rgb_invalid) (not accepted))
    (=> (not no_spec_drift) (not accepted))
    (=> (not challenger_ok) (not accepted))
    (=> (not all_checks_satisfied) (not accepted))
    ; 6. Active replay mismatch NEVER yields acceptance (even with trusted producer);
    ;    self-hashed un-replayed unsigned receipts and disallowed or deterministically
    ;    unmatched environmental skips (without trusted producer) NEVER yield acceptance.
    (=> (= replay rr_mismatch) (not accepted))
    (=> (and (= replay rr_not_performed) (= producer rprod_not_established))
        (not accepted))
    (=> (and (= replay rr_env_skipped) (not allow_env_skip) (= producer rprod_not_established))
        (not accepted))
    (=> (and (= replay rr_env_skipped) allow_env_skip (not det_replay_matched) (= producer rprod_not_established))
        (not accepted))
    ; 7. Environmental skips NEVER accept un-replayed smt.cert.* receipts (without trusted producer).
    (=> (and has_smt_cert (= replay rr_env_skipped) (= producer rprod_not_established))
        (not accepted)))))
(echo "OBLIGATION:proof_8b_receipt_acceptance")
(check-sat)
(pop)

; Proof 8b signature fail-closed: matching a trusted key, or verifying a signature
; for any other receipt, cannot substitute for verification of the current receipt.
; No replay outcome can rescue an invalid, untrusted or required-but-missing signature.
(push)
(declare-const signature_present Bool)
(declare-const format_valid Bool)
(declare-const trusted_key_matches Bool)
(declare-const signature_valid_for_receipt Bool)
(declare-const require_signature Bool)
(declare-const replay ReceiptReplay)
(declare-const det_replay_matched Bool)
(declare-const allow_env_skip Bool)

(define-fun producer () ReceiptProducer
  (receipt_signature_producer ri_valid signature_present format_valid
                              trusted_key_matches signature_valid_for_receipt))

(assert (or
  (and signature_present
       (not (and format_valid trusted_key_matches signature_valid_for_receipt)))
  (and require_signature (not signature_present))))
(assert (receipt_change_accepted
          ri_valid rp_verified rv_passed true rgb_valid rs_complete true true
          replay det_replay_matched allow_env_skip producer signature_present
          require_signature false))
(echo "OBLIGATION:proof_8b_signature_fail_closed")
(check-sat)
(pop)

; Proof 8b-2: Anti-Drift Specification Monotonicity & Transitivity.
; Proves over all inputs that spec_antidrift_ok rejects base manifest or TSV
; corruption/deletion/invalidation, newly introduced invalid manifests/TSVs,
; removal or weakening of checks/obligations/protected paths/TSV rows, policy
; deletion or downgrade, pack deletion or weakening (including pqc -> unset),
; and false -> true relaxation of escape-hatch flags, while monotonic
; strengthening always passes and spec_antidrift_ok itself is transitive across
; stacked revisions (base -> mid -> head).
(push)
(declare-const base_manifest_exists Bool)
(declare-const base_manifest_valid Bool)
(declare-const mid_manifest_exists Bool)
(declare-const mid_manifest_valid Bool)
(declare-const head_manifest_present Bool)
(declare-const head_manifest_valid Bool)
(declare-const checks_retained_bm Bool)
(declare-const checks_retained_mh Bool)
(declare-const checks_retained_bh Bool)
(declare-const obligations_retained_bm Bool)
(declare-const obligations_retained_mh Bool)
(declare-const obligations_retained_bh Bool)
(declare-const protected_paths_retained_bm Bool)
(declare-const protected_paths_retained_mh Bool)
(declare-const protected_paths_retained_bh Bool)
(declare-const base_policy ReceiptPolicy)
(declare-const mid_policy ReceiptPolicy)
(declare-const head_policy ReceiptPolicy)
(declare-const base_pack PackID)
(declare-const mid_pack PackID)
(declare-const head_pack PackID)
(declare-const base_allow_scope_override Bool)
(declare-const mid_allow_scope_override Bool)
(declare-const head_allow_scope_override Bool)
(declare-const base_allow_env_skip Bool)
(declare-const mid_allow_env_skip Bool)
(declare-const head_allow_env_skip Bool)
(declare-const base_tsv_exists Bool)
(declare-const base_tsv_valid Bool)
(declare-const mid_tsv_exists Bool)
(declare-const mid_tsv_valid Bool)
(declare-const head_tsv_present Bool)
(declare-const head_tsv_valid Bool)
(declare-const tsv_ids_retained_bm Bool)
(declare-const tsv_ids_retained_mh Bool)
(declare-const tsv_ids_retained_bh Bool)
(declare-const tsv_kinds_not_weakened_bm Bool)
(declare-const tsv_kinds_not_weakened_mh Bool)
(declare-const tsv_kinds_not_weakened_bh Bool)
(declare-const tsv_expected_not_weakened_bm Bool)
(declare-const tsv_expected_not_weakened_mh Bool)
(declare-const tsv_expected_not_weakened_bh Bool)

(define-fun antidrift () Bool
  (spec_antidrift_ok
    base_manifest_exists base_manifest_valid
    head_manifest_present head_manifest_valid
    checks_retained_bh obligations_retained_bh protected_paths_retained_bh
    base_policy head_policy
    base_pack head_pack
    base_allow_scope_override head_allow_scope_override
    base_allow_env_skip head_allow_env_skip
    base_tsv_exists base_tsv_valid
    head_tsv_present head_tsv_valid
    tsv_ids_retained_bh tsv_kinds_not_weakened_bh tsv_expected_not_weakened_bh))

(define-fun antidrift_bm () Bool
  (spec_antidrift_ok
    base_manifest_exists base_manifest_valid
    mid_manifest_exists mid_manifest_valid
    checks_retained_bm obligations_retained_bm protected_paths_retained_bm
    base_policy mid_policy
    base_pack mid_pack
    base_allow_scope_override mid_allow_scope_override
    base_allow_env_skip mid_allow_env_skip
    base_tsv_exists base_tsv_valid
    mid_tsv_exists mid_tsv_valid
    tsv_ids_retained_bm tsv_kinds_not_weakened_bm tsv_expected_not_weakened_bm))

(define-fun antidrift_mh () Bool
  (spec_antidrift_ok
    mid_manifest_exists mid_manifest_valid
    head_manifest_present head_manifest_valid
    checks_retained_mh obligations_retained_mh protected_paths_retained_mh
    mid_policy head_policy
    mid_pack head_pack
    mid_allow_scope_override head_allow_scope_override
    mid_allow_env_skip head_allow_env_skip
    mid_tsv_exists mid_tsv_valid
    head_tsv_present head_tsv_valid
    tsv_ids_retained_mh tsv_kinds_not_weakened_mh tsv_expected_not_weakened_mh))

(assert (not
  (and
    ; 1. spec_antidrift_ok = true implies no manifest corruption/deletion/weakening
    ;    when base manifest exists, and newly introduced manifests must be valid.
    (=> (and antidrift (not base_manifest_exists) head_manifest_present)
        head_manifest_valid)
    (=> (and antidrift base_manifest_exists)
        (and base_manifest_valid
             head_manifest_present
             head_manifest_valid
             checks_retained_bh
             obligations_retained_bh
             protected_paths_retained_bh
             (receipt_policy_not_weakened base_policy head_policy)
             (=> (not (= base_pack pack_unset))
                 (and (not (= head_pack pack_unset))
                      (pack_includes head_pack base_pack)))
             (not (and (not base_allow_scope_override) head_allow_scope_override))
             (not (and (not base_allow_env_skip) head_allow_env_skip))))
    ; 2. spec_antidrift_ok = true implies no TSV corruption/deletion/weakening
    ;    when base TSV exists, and newly introduced TSVs must be valid.
    (=> (and antidrift (not base_tsv_exists) head_tsv_present)
        head_tsv_valid)
    (=> (and antidrift base_tsv_exists)
        (and base_tsv_valid
             head_tsv_present
             head_tsv_valid
             tsv_ids_retained_bh
             tsv_kinds_not_weakened_bh
             tsv_expected_not_weakened_bh))
    ; 3. Explicit pack weakening rejection (including pqc -> unset single-commit bypass).
    (=> (and base_manifest_exists (= base_pack pack_all) (not (= head_pack pack_all)))
        (not antidrift))
    (=> (and base_manifest_exists (= base_pack pack_hardening)
             (or (= head_pack pack_pqc) (= head_pack pack_unset)))
        (not antidrift))
    (=> (and base_manifest_exists (= base_pack pack_pqc)
             (or (= head_pack pack_hardening) (= head_pack pack_unset)))
        (not antidrift))
    ; 4. Explicit policy deletion and downgrade rejection.
    (=> (and base_manifest_exists (not (= base_policy rpol_unset)) (= head_policy rpol_unset))
        (not antidrift))
    (=> (and base_manifest_exists (= base_policy rpol_cnsa_2_0) (not (= head_policy rpol_cnsa_2_0)))
        (not antidrift))
    (=> (and base_manifest_exists (= base_policy rpol_quantum_leap_2027)
             (not (or (= head_policy rpol_quantum_leap_2027) (= head_policy rpol_cnsa_2_0))))
        (not antidrift))
    (=> (and base_manifest_exists (= base_policy rpol_custom_a) (not (= head_policy rpol_custom_a)))
        (not antidrift))
    ; 5. Explicit fail-closed rejection on corrupt base or newly introduced invalid head.
    (=> (and base_manifest_exists (not base_manifest_valid)) (not antidrift))
    (=> (and (not base_manifest_exists) head_manifest_present (not head_manifest_valid)) (not antidrift))
    (=> (and base_tsv_exists (not base_tsv_valid)) (not antidrift))
    (=> (and (not base_tsv_exists) head_tsv_present (not head_tsv_valid)) (not antidrift))
    ; 6. Explicit escape-hatch relaxation rejection (false -> true).
    (=> (and base_manifest_exists (not base_allow_scope_override) head_allow_scope_override)
        (not antidrift))
    (=> (and base_manifest_exists (not base_allow_env_skip) head_allow_env_skip)
        (not antidrift))
    ; 7. Monotonic strengthening always passes.
    (=> (and (=> base_manifest_exists (and base_manifest_valid head_manifest_present))
             (=> head_manifest_present head_manifest_valid)
             checks_retained_bh
             obligations_retained_bh
             protected_paths_retained_bh
             (receipt_policy_not_weakened base_policy head_policy)
             (=> (not (= base_pack pack_unset))
                 (or (= head_pack pack_all) (= head_pack base_pack)))
             (=> head_allow_scope_override base_allow_scope_override)
             (=> head_allow_env_skip base_allow_env_skip)
             (=> base_tsv_exists (and base_tsv_valid head_tsv_present))
             (=> head_tsv_present head_tsv_valid)
             tsv_ids_retained_bh
             tsv_kinds_not_weakened_bh
             tsv_expected_not_weakened_bh)
        antidrift)
    ; 8. Transitivity of spec_antidrift_ok across stacked revisions (base -> mid -> head)
    ;    under subset/order transitivity of set-retention predicates.
    (=> (and antidrift_bm
             antidrift_mh
             (=> (and checks_retained_bm checks_retained_mh) checks_retained_bh)
             (=> (and obligations_retained_bm obligations_retained_mh) obligations_retained_bh)
             (=> (and protected_paths_retained_bm protected_paths_retained_mh) protected_paths_retained_bh)
             (=> (and tsv_ids_retained_bm tsv_ids_retained_mh) tsv_ids_retained_bh)
             (=> (and tsv_kinds_not_weakened_bm tsv_kinds_not_weakened_mh) tsv_kinds_not_weakened_bh)
             (=> (and tsv_expected_not_weakened_bm tsv_expected_not_weakened_mh) tsv_expected_not_weakened_bh))
        antidrift))))
(echo "OBLIGATION:proof_8b_antidrift_monotonicity")
(check-sat)
(pop)

; =============================================================================
; THEOREM 8a: 5-Pack Join-Semilattice & Atomic Pack Isolation
; Source: internal/model/types.go (PackID, Includes),
;         internal/policy/policy.go (ParsePack, EffectivePack)
; =============================================================================

(declare-datatype PackID5 (
  (pack5_unset)
  (pack5_pqc)
  (pack5_hardening)
  (pack5_agent_sec)
  (pack5_supply_chain)
  (pack5_all)
))

(define-fun pack5_effective ((p PackID5)) PackID5
  (ite (= p pack5_unset) pack5_pqc p))

(define-fun pack5_is_atomic ((t PackID5)) Bool
  (and (not (= t pack5_unset))
       (not (= t pack5_all))))

(define-fun pack5_includes ((p PackID5) (target PackID5)) Bool
  (let ((ep (pack5_effective p)))
    (and (not (= target pack5_unset))
         (or (= ep pack5_all)
             (= ep target)))))

; Distinct atomic packs have only all as a common upper bound in PackID5.
(define-fun pack5_join ((a PackID5) (b PackID5)) PackID5
  (let ((ea (pack5_effective a))
        (eb (pack5_effective b)))
    (ite (= ea eb) ea pack5_all)))

(define-fun pack5_leq ((x PackID5) (y PackID5)) Bool
  (and (=> (pack5_includes x pack5_pqc) (pack5_includes y pack5_pqc))
       (=> (pack5_includes x pack5_hardening) (pack5_includes y pack5_hardening))
       (=> (pack5_includes x pack5_agent_sec) (pack5_includes y pack5_agent_sec))
       (=> (pack5_includes x pack5_supply_chain) (pack5_includes y pack5_supply_chain))))

; Context 8a exercises the combined pack and distinct atomic packs.
(push)
(assert (and
  (pack5_includes pack5_all pack5_pqc)
  (pack5_includes pack5_all pack5_hardening)
  (pack5_includes pack5_all pack5_agent_sec)
  (pack5_includes pack5_all pack5_supply_chain)
  (pack5_includes pack5_agent_sec pack5_agent_sec)
  (pack5_includes pack5_supply_chain pack5_supply_chain)
  (not (pack5_includes pack5_agent_sec pack5_pqc))
  (not (pack5_includes pack5_agent_sec pack5_hardening))
  (not (pack5_includes pack5_agent_sec pack5_all))
  (not (pack5_includes pack5_pqc pack5_agent_sec))
  (not (pack5_includes pack5_hardening pack5_agent_sec))
  (not (pack5_includes pack5_agent_sec pack5_supply_chain))
  (not (pack5_includes pack5_supply_chain pack5_agent_sec))))
(echo "OBLIGATION:ctx_8a_pack_agentsec_witness")
(check-sat)
(pop)

; Proof 8a shows default resolution, join laws, atomic LUB preservation and
; exactness for equal operands, partition completeness, and pack isolation.
(push)
(declare-const p8a_a PackID5)
(declare-const p8a_b PackID5)
(declare-const p8a_c PackID5)
(declare-const p8a_u PackID5)
(declare-const p8a_target PackID5)
(declare-const p8a_rule_fires Bool)

(define-fun p8a_enabled ((p PackID5)) Bool
  (and (pack5_includes p p8a_target) p8a_rule_fires))

(assert (not
  (and
    (= (pack5_effective pack5_unset) pack5_pqc)
    (= (pack5_includes pack5_unset p8a_target) (pack5_includes pack5_pqc p8a_target))
    (= (pack5_join pack5_unset p8a_a) (pack5_join pack5_pqc p8a_a))
    (not (pack5_includes p8a_a pack5_unset))
    (= (pack5_join p8a_a p8a_b) (pack5_join p8a_b p8a_a))
    (= (pack5_join (pack5_join p8a_a p8a_b) p8a_c)
       (pack5_join p8a_a (pack5_join p8a_b p8a_c)))
    (= (pack5_join p8a_a p8a_a) (pack5_effective p8a_a))
    (= (pack5_join pack5_all p8a_a) pack5_all)
    (= (pack5_join p8a_a pack5_all) pack5_all)
    ; A join preserves each included atom and equals the union of atoms
    ; when the effective operands coincide.
    (=> (and (pack5_is_atomic p8a_target)
             (or (pack5_includes p8a_a p8a_target) (pack5_includes p8a_b p8a_target)))
        (pack5_includes (pack5_join p8a_a p8a_b) p8a_target))
    (=> (and (pack5_is_atomic p8a_target) (= (pack5_effective p8a_a) (pack5_effective p8a_b)))
        (= (pack5_includes (pack5_join p8a_a p8a_b) p8a_target)
           (or (pack5_includes p8a_a p8a_target) (pack5_includes p8a_b p8a_target))))
    (= (pack5_leq (pack5_join p8a_a p8a_b) p8a_u)
       (and (pack5_leq p8a_a p8a_u) (pack5_leq p8a_b p8a_u)))
    (= (pack5_includes p8a_a pack5_all)
       (and (pack5_includes p8a_a pack5_pqc)
            (pack5_includes p8a_a pack5_hardening)
            (pack5_includes p8a_a pack5_agent_sec)
            (pack5_includes p8a_a pack5_supply_chain)))
    (=> (pack5_is_atomic p8a_target)
        (= (p8a_enabled pack5_all)
           (or (p8a_enabled pack5_pqc)
               (p8a_enabled pack5_hardening)
               (p8a_enabled pack5_agent_sec)
               (p8a_enabled pack5_supply_chain))))
    ; Every atomic pack includes exactly itself, in particular supply-chain
    ; is isolated in both directions from pqc, hardening, and agent-sec.
    (=> (pack5_is_atomic p8a_a)
        (= (pack5_includes p8a_a p8a_target) (= p8a_a p8a_target))))))
(echo "OBLIGATION:proof_8a_pack_semilattice")
(check-sat)
(pop)

; BEGIN GENERATED: proof_8c
; =============================================================================
; THEOREM 8c: Agent Policy Fail-Closed Evaluation & Semantic Non-Expansion
; Source: internal/agentpolicy/decision.go (decisionRuleTable, Evaluate),
;         internal/agentpolicy/diff.go (ComparePolicies)
; =============================================================================

(declare-datatype APTool (
  (ap_tool_read_file)
  (ap_tool_list_files)
  (ap_tool_edit_file)
  (ap_tool_write_file)
  (ap_tool_delete_file)
  (ap_tool_shell_exec)
  (ap_tool_unknown)
))

(declare-datatype APReason (
  (ap_r_invalid_policy)
  (ap_r_unknown_tool)
  (ap_r_max_tool_calls_exceeded)
  (ap_r_read_only)
  (ap_r_tool_denied)
  (ap_r_tool_not_allowed)
  (ap_r_invalid_path)
  (ap_r_outside_write_scope)
  (ap_r_max_file_bytes_exceeded)
  (ap_r_approval_required)
  (ap_r_allowed)
))

(define-fun ap_is_known_tool ((t APTool)) Bool
  (not (= t ap_tool_unknown)))

(define-fun ap_is_mutating_tool ((t APTool)) Bool
  (or
      (= t ap_tool_edit_file)
      (= t ap_tool_write_file)
      (= t ap_tool_delete_file)
      (= t ap_tool_shell_exec)))

(define-fun ap_is_file_mutating_tool ((t APTool)) Bool
  (or
      (= t ap_tool_edit_file)
      (= t ap_tool_write_file)
      (= t ap_tool_delete_file)))

(define-fun ap_is_path_bearing ((t APTool) (has_target_path Bool)) Bool
  (or
      (= t ap_tool_read_file)
      (= t ap_tool_edit_file)
      (= t ap_tool_write_file)
      (= t ap_tool_delete_file)
      (and (= t ap_tool_list_files) has_target_path)))

(define-fun ap_effective_max_bytes ((raw Int)) Int
  (ite (= raw 0) 262144 raw))

(define-fun ap_effective_max_calls ((raw Int)) Int
  (ite (= raw 0) 64 raw))

(define-fun ap_eval_reason
  ((policy_valid Bool)
   (read_only Bool)
   (has_allowlist Bool)
   (tool_allowed Bool)
   (tool_denied Bool)
   (in_write_scope Bool)
   (approval_required Bool)
   (max_file_bytes Int)
   (max_tool_calls Int)
   (tool APTool)
   (has_target_path Bool)
   (path_valid Bool)
   (file_bytes Int)
   (call_index Int)
   (approved Bool)) APReason
  (let ((eff_max_bytes (ap_effective_max_bytes max_file_bytes))
        (eff_max_calls (ap_effective_max_calls max_tool_calls)))
    (ite (not policy_valid) ap_r_invalid_policy
    (ite (not (ap_is_known_tool tool)) ap_r_unknown_tool
    (ite (or (<= call_index 0) (> call_index eff_max_calls)) ap_r_max_tool_calls_exceeded
    (ite (and read_only (ap_is_mutating_tool tool)) ap_r_read_only
    (ite tool_denied ap_r_tool_denied
    (ite (and has_allowlist (not tool_allowed)) ap_r_tool_not_allowed
    (ite (and (ap_is_path_bearing tool has_target_path) (not path_valid)) ap_r_invalid_path
    (ite (and (ap_is_file_mutating_tool tool) (not in_write_scope)) ap_r_outside_write_scope
    (ite (or (< file_bytes 0) (> file_bytes eff_max_bytes)) ap_r_max_file_bytes_exceeded
    (ite (and approval_required (not approved)) ap_r_approval_required
    ap_r_allowed))))))))))))

(define-fun ap_allows
  ((policy_valid Bool)
   (read_only Bool)
   (has_allowlist Bool)
   (tool_allowed Bool)
   (tool_denied Bool)
   (in_write_scope Bool)
   (approval_required Bool)
   (max_file_bytes Int)
   (max_tool_calls Int)
   (tool APTool)
   (has_target_path Bool)
   (path_valid Bool)
   (file_bytes Int)
   (call_index Int)
   (approved Bool)) Bool
  (= (ap_eval_reason policy_valid read_only has_allowlist tool_allowed tool_denied
                     in_write_scope approval_required max_file_bytes max_tool_calls
                     tool has_target_path path_valid file_bytes call_index approved)
     ap_r_allowed))

(define-fun ap_tool_enabled
  ((read_only Bool)
   (has_allowlist Bool)
   (tool_allowed Bool)
   (tool_denied Bool)
   (tool APTool)) Bool
  (and (ap_is_known_tool tool)
       (not (and read_only (ap_is_mutating_tool tool)))
       (not tool_denied)
       (or (not has_allowlist) tool_allowed)))

; Context 8c: Reachability witness confirming allowed and denied paths are non-vacuous.
(push)
(assert (and
  (ap_allows true true false false false false false 0 0 ap_tool_read_file true true 1024 1 false)
  (ap_allows true false true true false true true 0 0 ap_tool_write_file true true 1024 1 true)
  (ap_allows true true false false false false false 0 0 ap_tool_list_files false false 0 1 false)
  (= (ap_eval_reason true false true true true true false 0 0 ap_tool_write_file true true 10 1 true)
     ap_r_tool_denied)
  (= (ap_eval_reason true true false false false false false 0 0 ap_tool_shell_exec false false 0 1 true)
     ap_r_read_only)))
(echo "OBLIGATION:ctx_8c_agent_policy_witness")
(check-sat)
(pop)

; Proof 8c-1: Every fail-closed rule in decisionRuleTable always denies, and allow implies all guards pass.
(push)
(declare-const policy_valid Bool)
(declare-const read_only Bool)
(declare-const has_allowlist Bool)
(declare-const tool_allowed Bool)
(declare-const tool_denied Bool)
(declare-const in_write_scope Bool)
(declare-const approval_required Bool)
(declare-const max_file_bytes Int)
(declare-const max_tool_calls Int)
(declare-const tool APTool)
(declare-const has_target_path Bool)
(declare-const path_valid Bool)
(declare-const file_bytes Int)
(declare-const call_index Int)
(declare-const approved Bool)

(define-fun eff_max_bytes () Int (ap_effective_max_bytes max_file_bytes))
(define-fun eff_max_calls () Int (ap_effective_max_calls max_tool_calls))
(define-fun allows () Bool
  (ap_allows policy_valid read_only has_allowlist tool_allowed tool_denied
             in_write_scope approval_required max_file_bytes max_tool_calls
             tool has_target_path path_valid file_bytes call_index approved))

(assert (not
  (and
    (=> (not policy_valid) (not allows))
    (=> (not (ap_is_known_tool tool)) (not allows))
    (=> (or (<= call_index 0) (> call_index eff_max_calls)) (not allows))
    (=> (and read_only (ap_is_mutating_tool tool)) (not allows))
    (=> tool_denied (not allows))
    (=> (and has_allowlist (not tool_allowed)) (not allows))
    (=> (and (ap_is_path_bearing tool has_target_path) (not path_valid)) (not allows))
    (=> (and (ap_is_file_mutating_tool tool) (not in_write_scope)) (not allows))
    (=> (or (< file_bytes 0) (> file_bytes eff_max_bytes)) (not allows))
    (=> (and approval_required (not approved)) (not allows))
    (=> allows
        (and
          (not (not policy_valid))
          (not (not (ap_is_known_tool tool)))
          (not (or (<= call_index 0) (> call_index eff_max_calls)))
          (not (and read_only (ap_is_mutating_tool tool)))
          (not tool_denied)
          (not (and has_allowlist (not tool_allowed)))
          (not (and (ap_is_path_bearing tool has_target_path) (not path_valid)))
          (not (and (ap_is_file_mutating_tool tool) (not in_write_scope)))
          (not (or (< file_bytes 0) (> file_bytes eff_max_bytes)))
          (not (and approval_required (not approved))))))))
(echo "OBLIGATION:proof_8c_agent_policy_fail_closed")
(check-sat)
(pop)

; Proof 8c-2: Non-expansion predicates guarantee (head_allows => base_allows) for all concrete requests.
(push)
(declare-const base_valid Bool)
(declare-const base_read_only Bool)
(declare-const base_has_allowlist Bool)
(declare-const base_tool_allowed Bool)
(declare-const base_tool_denied Bool)
(declare-const base_in_write_scope Bool)
(declare-const base_approval_required Bool)
(declare-const base_max_file_bytes Int)
(declare-const base_max_tool_calls Int)
(declare-const head_valid Bool)
(declare-const head_read_only Bool)
(declare-const head_has_allowlist Bool)
(declare-const head_tool_allowed Bool)
(declare-const head_tool_denied Bool)
(declare-const head_in_write_scope Bool)
(declare-const head_approval_required Bool)
(declare-const head_max_file_bytes Int)
(declare-const head_max_tool_calls Int)
(declare-const tool APTool)
(declare-const has_target_path Bool)
(declare-const path_valid Bool)
(declare-const file_bytes Int)
(declare-const call_index Int)
(declare-const approved Bool)

(define-fun base_enabled () Bool
  (ap_tool_enabled base_read_only base_has_allowlist base_tool_allowed base_tool_denied tool))
(define-fun head_enabled () Bool
  (ap_tool_enabled head_read_only head_has_allowlist head_tool_allowed head_tool_denied tool))
(define-fun base_allows () Bool
  (ap_allows base_valid base_read_only base_has_allowlist base_tool_allowed base_tool_denied
             base_in_write_scope base_approval_required base_max_file_bytes base_max_tool_calls
             tool has_target_path path_valid file_bytes call_index approved))
(define-fun head_allows () Bool
  (ap_allows head_valid head_read_only head_has_allowlist head_tool_allowed head_tool_denied
             head_in_write_scope head_approval_required head_max_file_bytes head_max_tool_calls
             tool has_target_path path_valid file_bytes call_index approved))
(define-fun per_tool_non_expansion () Bool
  (and base_valid
       head_valid
       (>= base_max_file_bytes 0)
       (>= head_max_file_bytes 0)
       (>= base_max_tool_calls 0)
       (>= head_max_tool_calls 0)
       (=> head_enabled base_enabled)
       (=> head_enabled (=> (ap_is_file_mutating_tool tool) (=> head_in_write_scope base_in_write_scope)))
       (=> head_enabled (=> base_approval_required head_approval_required))
       (=> head_enabled (<= (ap_effective_max_bytes head_max_file_bytes) (ap_effective_max_bytes base_max_file_bytes)))
       (=> head_enabled (<= (ap_effective_max_calls head_max_tool_calls) (ap_effective_max_calls base_max_tool_calls)))))
(define-fun global_monotonic_refinement () Bool
  (and base_valid
       head_valid
       (>= base_max_file_bytes 0)
       (>= head_max_file_bytes 0)
       (>= base_max_tool_calls 0)
       (>= head_max_tool_calls 0)
       (=> base_read_only head_read_only)
       (=> base_tool_denied head_tool_denied)
       (=> (or (not head_has_allowlist) head_tool_allowed)
           (or (not base_has_allowlist) base_tool_allowed))
       (=> head_in_write_scope base_in_write_scope)
       (=> base_approval_required head_approval_required)
       (<= (ap_effective_max_bytes head_max_file_bytes) (ap_effective_max_bytes base_max_file_bytes))
       (<= (ap_effective_max_calls head_max_tool_calls) (ap_effective_max_calls base_max_tool_calls))))

(assert (not
  (and
    (=> per_tool_non_expansion (=> head_allows base_allows))
    (=> global_monotonic_refinement per_tool_non_expansion)
    (=> global_monotonic_refinement (=> head_allows base_allows)))))
(echo "OBLIGATION:proof_8c_non_expansion_soundness")
(check-sat)
(pop)
; END GENERATED: proof_8c

; =============================================================================
; THEOREM 9: Proof-Gate Verdict Soundness & SSHD Non-Regression Lattice
; Source: internal/lrat/verify.go (verifyProof, VerifyBytes),
;         internal/lean4/verify.go (VerifyProject),
;         internal/lean4/axioms.go (isSorryAxiom, validateAxioms),
;         internal/sshdiff/compare.go (CompareEffectiveModels, permitRootLoginRank,
;                                      allowTCPForwardingMask, gatewayPortsRank,
;                                      effectiveNumericBound),
;         internal/sshdiff/git.go (EvaluateGitRange)
; =============================================================================

(declare-datatype ProofGateOutcome (
  (pg_proven)
  (pg_disproven)
  (pg_failed)
  (pg_unknown)
))

(declare-datatype SSHDPermitRootLogin (
  (sshd_prl_no)
  (sshd_prl_forced_commands_only)
  (sshd_prl_prohibit_password)
  (sshd_prl_yes)
))

(declare-datatype SSHDAllowTcpForwarding (
  (sshd_tcp_no)
  (sshd_tcp_local)
  (sshd_tcp_remote)
  (sshd_tcp_yes)
))

(declare-datatype SSHDGatewayPorts (
  (sshd_gp_no)
  (sshd_gp_clientspecified)
  (sshd_gp_yes)
))

; Models proof-certificate verdict evaluation across internal/lrat and internal/lean4:
; 1. Base-ref theorem-signature anti-drift (spec_drifted) runs FIRST and emits pg_disproven
;    even under --no-exec or when external checkers (lake) are unavailable.
; 2. Forged steps or static sorry/admit tokens fail closed as pg_failed.
; 3. Disabled execution (no_exec), missing external checker (not checker_available), or
;    solver/timeout budget exhaustion (budget_exhausted) emit pg_unknown (never pg_proven,
;    never pg_disproven).
; 4. Otherwise pg_proven holds iff empty_clause_or_build_ok and axioms_approved.
(define-fun proof_gate_eval
  ((spec_drifted Bool)
   (forged Bool)
   (has_sorry_or_admit Bool)
   (no_exec Bool)
   (checker_available Bool)
   (budget_exhausted Bool)
   (empty_clause_or_build_ok Bool)
   (axioms_approved Bool)) ProofGateOutcome
  (ite spec_drifted
       pg_disproven
  (ite (or forged has_sorry_or_admit)
       pg_failed
  (ite (or no_exec (not checker_available) budget_exhausted)
       pg_unknown
  (ite (and empty_clause_or_build_ok axioms_approved)
       pg_proven
       pg_failed)))))

; Models internal/receipt/verify.go:obligationSatisfied for checked_proof_certificate.
(define-fun proof_cert_obligation_accepted
  ((outcome ProofGateOutcome)
   (provenance ReceiptProvenance)
   (complete_for_scope Bool)) Bool
  (and (= outcome pg_proven)
       (= provenance rp_verified)
       complete_for_scope))

; Models additional smt.cert.* ProofConfig/engine/digest bindings in internal/receipt/verify.go.
(define-fun smt_cert_obligation_accepted
  ((outcome ProofGateOutcome)
   (provenance ReceiptProvenance)
   (complete_for_scope Bool)
   (has_proof_config Bool)
   (non_external Bool)
   (engine_matches_format Bool)
   (has_digests Bool)) Bool
  (and (proof_cert_obligation_accepted outcome provenance complete_for_scope)
       has_proof_config
       non_external
       engine_matches_format
       has_digests))

; PermitRootLogin capability rank: no (0) < forced-commands-only (1) < prohibit-password (2) < yes (3).
(define-fun sshd_prl_rank ((v SSHDPermitRootLogin)) Int
  (ite (= v sshd_prl_no) 0
  (ite (= v sshd_prl_forced_commands_only) 1
  (ite (= v sshd_prl_prohibit_password) 2
       3))))

; AllowTcpForwarding 2-bit subset lattice over {local, remote}.
(define-fun sshd_tcp_allows_local ((v SSHDAllowTcpForwarding)) Bool
  (or (= v sshd_tcp_local) (= v sshd_tcp_yes)))

(define-fun sshd_tcp_allows_remote ((v SSHDAllowTcpForwarding)) Bool
  (or (= v sshd_tcp_remote) (= v sshd_tcp_yes)))

(define-fun sshd_tcp_subset ((head_tcp SSHDAllowTcpForwarding) (base_tcp SSHDAllowTcpForwarding)) Bool
  (and (=> (sshd_tcp_allows_local head_tcp) (sshd_tcp_allows_local base_tcp))
       (=> (sshd_tcp_allows_remote head_tcp) (sshd_tcp_allows_remote base_tcp))))

; GatewayPorts capability rank: no (0) < clientspecified (1) < yes (2).
(define-fun sshd_gp_rank ((v SSHDGatewayPorts)) Int
  (ite (= v sshd_gp_no) 0
  (ite (= v sshd_gp_clientspecified) 1
       2)))

; LoginGraceTime ordering: 0 maps to sentinel unlimited (math.MaxInt64 in Go), strictly
; exceeding every finite positive bound.
(define-fun sshd_grace_unlimited_sentinel () Int
  9223372036854775807)

(define-fun sshd_grace_effective_bound ((g Int)) Int
  (ite (= g 0) sshd_grace_unlimited_sentinel g))

(define-fun sshd_grace_leq ((head_g Int) (base_g Int)) Bool
  (or (= base_g 0)
      (and (> head_g 0) (<= head_g base_g))))

(define-fun sshd_grace_expanded ((base_g Int) (head_g Int)) Bool
  (not (sshd_grace_leq head_g base_g)))

(define-fun sshd_has_regression
  ((base_prl SSHDPermitRootLogin) (head_prl SSHDPermitRootLogin)
   (base_tcp SSHDAllowTcpForwarding) (head_tcp SSHDAllowTcpForwarding)
   (base_gp SSHDGatewayPorts) (head_gp SSHDGatewayPorts)
   (base_grace Int) (head_grace Int)) Bool
  (or (> (sshd_prl_rank head_prl) (sshd_prl_rank base_prl))
      (not (sshd_tcp_subset head_tcp base_tcp))
      (> (sshd_gp_rank head_gp) (sshd_gp_rank base_gp))
      (sshd_grace_expanded base_grace head_grace)))

; Models internal/sshdiff/git.go:EvaluateGitRange verdict lattice:
; missing sshd -> pg_unknown; disproven beats unknown when a concrete regression witness
; coexists with conditional Match or external Include blocks; unsupported without regression -> pg_unknown.
(define-fun sshd_eval_outcome
  ((sshd_available Bool)
   (base_prl SSHDPermitRootLogin) (head_prl SSHDPermitRootLogin)
   (base_tcp SSHDAllowTcpForwarding) (head_tcp SSHDAllowTcpForwarding)
   (base_gp SSHDGatewayPorts) (head_gp SSHDGatewayPorts)
   (base_grace Int) (head_grace Int)
   (has_unsupported_match_or_include Bool)) ProofGateOutcome
  (ite (not sshd_available)
       pg_unknown
  (ite (sshd_has_regression base_prl head_prl base_tcp head_tcp base_gp head_gp base_grace head_grace)
       pg_disproven
  (ite has_unsupported_match_or_include
       pg_unknown
       pg_proven))))

; Context 9: Reachability witnesses for checked proof certificates and sshd non-regression.
(push)
(assert (and
  ; Valid checked certificate with no drift, sorry, or unapproved axioms produces pg_proven and is accepted.
  (= (proof_gate_eval false false false false true false true true) pg_proven)
  (proof_cert_obligation_accepted
    (proof_gate_eval false false false false true false true true)
    rp_verified
    true)
  ; Drifted theorem specification produces pg_disproven even under --no-exec / missing checker.
  (= (proof_gate_eval true false false true false false false false) pg_disproven)
  ; Forged certificate and missing-checker cases produce pg_failed and pg_unknown respectively.
  (= (proof_gate_eval false true false false true false true true) pg_failed)
  (= (proof_gate_eval false false false false false false false false) pg_unknown)
  ; smt.cert.* obligations require ProofConfig, non-external files, matching engine/format, and digests.
  (smt_cert_obligation_accepted pg_proven rp_verified true true true true true)
  (not (smt_cert_obligation_accepted pg_proven rp_verified true false true true true))
  (not (smt_cert_obligation_accepted pg_proven rp_verified true true true false true))
  (not (smt_cert_obligation_accepted pg_proven rp_verified true true true true false))
  ; SSHD tightening (prohibit-password -> forced-commands-only) passes as pg_proven,
  ; while PermitRootLogin expansions (no -> forced-commands-only and no -> yes) are pg_disproven.
  (= (sshd_eval_outcome true
       sshd_prl_prohibit_password sshd_prl_forced_commands_only
       sshd_tcp_yes sshd_tcp_local
       sshd_gp_clientspecified sshd_gp_no
       60 30 false)
     pg_proven)
  (= (sshd_eval_outcome true
       sshd_prl_no sshd_prl_forced_commands_only
       sshd_tcp_no sshd_tcp_no
       sshd_gp_no sshd_gp_no
       60 60 false)
     pg_disproven)
  (= (sshd_eval_outcome true
       sshd_prl_no sshd_prl_yes
       sshd_tcp_no sshd_tcp_no
       sshd_gp_no sshd_gp_no
       60 60 true)
     pg_disproven)))
(echo "OBLIGATION:ctx_9_proof_gate_witness")
(check-sat)
(pop)

; Proof 9a: Proof-Certificate Verdict Soundness, Epistemic Guard, and Anti-Drift Priority.
(push)
(declare-const p9a_spec_drifted Bool)
(declare-const p9a_forged Bool)
(declare-const p9a_has_sorry_or_admit Bool)
(declare-const p9a_no_exec Bool)
(declare-const p9a_checker_available Bool)
(declare-const p9a_budget_exhausted Bool)
(declare-const p9a_empty_clause_or_build_ok Bool)
(declare-const p9a_axioms_approved Bool)
(declare-const p9a_provenance ReceiptProvenance)
(declare-const p9a_complete_for_scope Bool)
(declare-const p9a_has_proof_config Bool)
(declare-const p9a_non_external Bool)
(declare-const p9a_engine_matches_format Bool)
(declare-const p9a_has_digests Bool)

(define-fun p9a_outcome () ProofGateOutcome
  (proof_gate_eval
    p9a_spec_drifted
    p9a_forged
    p9a_has_sorry_or_admit
    p9a_no_exec
    p9a_checker_available
    p9a_budget_exhausted
    p9a_empty_clause_or_build_ok
    p9a_axioms_approved))

(define-fun p9a_accepted () Bool
  (proof_cert_obligation_accepted
    p9a_outcome
    p9a_provenance
    p9a_complete_for_scope))

(define-fun p9a_smt_accepted () Bool
  (smt_cert_obligation_accepted
    p9a_outcome
    p9a_provenance
    p9a_complete_for_scope
    p9a_has_proof_config
    p9a_non_external
    p9a_engine_matches_format
    p9a_has_digests))

(assert (not
  (and
    ; 1. pg_proven (and checked_proof_certificate acceptance) holds ONLY IF every soundness guard holds.
    (=> (= p9a_outcome pg_proven)
        (and p9a_empty_clause_or_build_ok
             (not p9a_spec_drifted)
             (not p9a_forged)
             (not p9a_has_sorry_or_admit)
             p9a_axioms_approved
             (not p9a_no_exec)
             p9a_checker_available
             (not p9a_budget_exhausted)))
    (=> p9a_accepted
        (and (= p9a_outcome pg_proven)
             (= p9a_provenance rp_verified)
             p9a_complete_for_scope
             p9a_empty_clause_or_build_ok
             (not p9a_spec_drifted)
             (not p9a_forged)
             (not p9a_has_sorry_or_admit)
             p9a_axioms_approved
             (not p9a_no_exec)
             p9a_checker_available
             (not p9a_budget_exhausted)))
    (=> (not p9a_complete_for_scope)
        (not p9a_accepted))
    ; 2. Missing checker, budget exhaustion, or --no-exec without spec_drifted/forged/sorry
    ;    yields pg_unknown, and without spec_drifted NEVER yields pg_proven or pg_disproven.
    (=> (and (or (not p9a_checker_available) p9a_budget_exhausted p9a_no_exec)
             (not p9a_spec_drifted)
             (not p9a_forged)
             (not p9a_has_sorry_or_admit))
        (= p9a_outcome pg_unknown))
    (=> (and (or (not p9a_checker_available) p9a_budget_exhausted p9a_no_exec)
             (not p9a_spec_drifted))
        (and (not (= p9a_outcome pg_proven))
             (not (= p9a_outcome pg_disproven))
             (not p9a_accepted)))
    ; 3. Theorem-signature drift yields pg_disproven even when checker is unavailable or no_exec is set.
    (=> p9a_spec_drifted
        (and (= p9a_outcome pg_disproven)
             (not p9a_accepted)
             (not p9a_smt_accepted)))
    ; 4. smt.cert.* obligation acceptance additionally requires ProofConfig, non-external binding,
    ;    format-consistent engine, and non-empty obligation/evidence digests.
    (=> p9a_smt_accepted
        (and p9a_accepted
             p9a_has_proof_config
             p9a_non_external
             p9a_engine_matches_format
             p9a_has_digests)))))
(echo "OBLIGATION:proof_9a_cert_verdict_soundness")
(check-sat)
(pop)

; Proof 9b: SSHD Effective-Configuration Capability Lattice Non-Regression & Disproof Precedence.
(push)
(declare-const p9b_sshd_available Bool)
(declare-const p9b_base_prl SSHDPermitRootLogin)
(declare-const p9b_mid_prl SSHDPermitRootLogin)
(declare-const p9b_head_prl SSHDPermitRootLogin)
(declare-const p9b_base_tcp SSHDAllowTcpForwarding)
(declare-const p9b_mid_tcp SSHDAllowTcpForwarding)
(declare-const p9b_head_tcp SSHDAllowTcpForwarding)
(declare-const p9b_base_gp SSHDGatewayPorts)
(declare-const p9b_mid_gp SSHDGatewayPorts)
(declare-const p9b_head_gp SSHDGatewayPorts)
(declare-const p9b_base_grace Int)
(declare-const p9b_mid_grace Int)
(declare-const p9b_head_grace Int)
(declare-const p9b_has_unsupported_match_or_include Bool)

(assert (>= p9b_base_grace 0))
(assert (>= p9b_mid_grace 0))
(assert (>= p9b_head_grace 0))

(define-fun p9b_regressed () Bool
  (sshd_has_regression
    p9b_base_prl p9b_head_prl
    p9b_base_tcp p9b_head_tcp
    p9b_base_gp p9b_head_gp
    p9b_base_grace p9b_head_grace))

(define-fun p9b_outcome () ProofGateOutcome
  (sshd_eval_outcome
    p9b_sshd_available
    p9b_base_prl p9b_head_prl
    p9b_base_tcp p9b_head_tcp
    p9b_base_gp p9b_head_gp
    p9b_base_grace p9b_head_grace
    p9b_has_unsupported_match_or_include))

(assert (not
  (and
    ; 1. Strict PermitRootLogin, GatewayPorts, and LoginGraceTime (0 -> unlimited) orderings.
    (< (sshd_prl_rank sshd_prl_no) (sshd_prl_rank sshd_prl_forced_commands_only))
    (< (sshd_prl_rank sshd_prl_forced_commands_only) (sshd_prl_rank sshd_prl_prohibit_password))
    (< (sshd_prl_rank sshd_prl_prohibit_password) (sshd_prl_rank sshd_prl_yes))
    (< (sshd_gp_rank sshd_gp_no) (sshd_gp_rank sshd_gp_clientspecified))
    (< (sshd_gp_rank sshd_gp_clientspecified) (sshd_gp_rank sshd_gp_yes))
    (not (sshd_tcp_subset sshd_tcp_remote sshd_tcp_local))
    (not (sshd_tcp_subset sshd_tcp_local sshd_tcp_remote))
    (sshd_grace_expanded 60 0)
    (=> (and (< p9b_base_grace sshd_grace_unlimited_sentinel)
             (< p9b_head_grace sshd_grace_unlimited_sentinel))
        (= (> (sshd_grace_effective_bound p9b_head_grace)
              (sshd_grace_effective_bound p9b_base_grace))
           (sshd_grace_expanded p9b_base_grace p9b_head_grace)))
    ; 2. Any expansion in PermitRootLogin, AllowTcpForwarding (including local -> remote),
    ;    GatewayPorts, or LoginGraceTime (including 60 -> 0) yields pg_disproven when sshd is
    ;    available, EVEN when has_unsupported_match_or_include is true.
    (=> (and p9b_sshd_available
             (or (> (sshd_prl_rank p9b_head_prl) (sshd_prl_rank p9b_base_prl))
                 (not (sshd_tcp_subset p9b_head_tcp p9b_base_tcp))
                 (> (sshd_gp_rank p9b_head_gp) (sshd_gp_rank p9b_base_gp))
                 (sshd_grace_expanded p9b_base_grace p9b_head_grace)))
        (= p9b_outcome pg_disproven))
    (= (sshd_eval_outcome true
         p9b_base_prl p9b_head_prl
         sshd_tcp_local sshd_tcp_remote
         p9b_base_gp p9b_head_gp
         p9b_base_grace p9b_head_grace
         p9b_has_unsupported_match_or_include)
       pg_disproven)
    (= (sshd_eval_outcome true
         p9b_base_prl p9b_head_prl
         p9b_base_tcp p9b_head_tcp
         p9b_base_gp p9b_head_gp
         60 0
         p9b_has_unsupported_match_or_include)
       pg_disproven)
    ; 3. Unsupported Match or external Include without a regression yields pg_unknown (never pg_proven).
    (=> (and p9b_sshd_available
             p9b_has_unsupported_match_or_include
             (not p9b_regressed))
        (and (= p9b_outcome pg_unknown)
             (not (= p9b_outcome pg_proven))))
    ; 4. Missing sshd binary yields pg_unknown (never pg_proven, never pg_disproven),
    ;    and pg_proven requires sshd_available, zero regressions, and zero unsupported constructs.
    (=> (not p9b_sshd_available)
        (= p9b_outcome pg_unknown))
    (= (= p9b_outcome pg_proven)
       (and p9b_sshd_available
            (not p9b_regressed)
            (not p9b_has_unsupported_match_or_include)))
    ; 5. Transitivity of SSHD effective non-regression across stacked commits (base -> mid -> head).
    (=> (and (not (sshd_has_regression
                    p9b_base_prl p9b_mid_prl
                    p9b_base_tcp p9b_mid_tcp
                    p9b_base_gp p9b_mid_gp
                    p9b_base_grace p9b_mid_grace))
             (not (sshd_has_regression
                    p9b_mid_prl p9b_head_prl
                    p9b_mid_tcp p9b_head_tcp
                    p9b_mid_gp p9b_head_gp
                    p9b_mid_grace p9b_head_grace)))
        (not p9b_regressed)))))
(echo "OBLIGATION:proof_9b_sshd_lattice_non_regression")
(check-sat)
(pop)

; Models internal/receipt/verify.go:obligationMatchesBuiltinBinding for tofu.* obligations.
(define-fun tofu_binding_ok
  ((has_proof_cfg Bool)
   (ob_id_matches Bool)
   (engine_and_scope_ok Bool)
   (evidence_replayable Bool)
   (tofu_external Bool)
   (tofu_binary_exec Bool)
   (is_tfplan Bool)
   (has_external_assumption Bool)
   (has_exec_ctx_external_assumption Bool)
   (method_symbolic Bool)
   (method_working_dir Bool)
   (has_env_checks Bool)) Bool
  (and has_proof_cfg
       ob_id_matches
       engine_and_scope_ok
       evidence_replayable
       (=> (not tofu_external)
           (and (not has_external_assumption)
                (not has_exec_ctx_external_assumption)))
       (ite method_symbolic
            (and (not method_working_dir)
                 (not tofu_external)
                 (not tofu_binary_exec)
                 (not is_tfplan))
       (ite method_working_dir
            (and has_env_checks
                 (ite tofu_external
                      has_external_assumption
                      (or is_tfplan tofu_binary_exec)))
            false))))

; Context 9c: Reachability witnesses for committed JSON, committed binary, and rejected external Tofu obligations.
(push)
(assert (and
  (tofu_binding_ok true true true true false false false false false true false false)
  (tofu_binding_ok true true true true false true false false false false true true)
  (not (tofu_binding_ok false true true true false false false false false true false false))
  (not (tofu_binding_ok true true true true false false false true false true false false))))
(echo "OBLIGATION:ctx_9c_tofu_binding_witness")
(check-sat)
(pop)

; Proof 9c: tofu.* receipt acceptance requires ProofConfig, valid method/assumption pairing, and no contradictory external assumptions.
(push)
(declare-const p9c_has_cfg Bool)
(declare-const p9c_id_match Bool)
(declare-const p9c_eng_scope Bool)
(declare-const p9c_ev_replay Bool)
(declare-const p9c_ext Bool)
(declare-const p9c_bin Bool)
(declare-const p9c_tfplan Bool)
(declare-const p9c_ob_ext_assump Bool)
(declare-const p9c_ctx_ext_assump Bool)
(declare-const p9c_m_sym Bool)
(declare-const p9c_m_wd Bool)
(declare-const p9c_has_env Bool)
(define-fun p9c_ok () Bool
  (tofu_binding_ok
    p9c_has_cfg p9c_id_match p9c_eng_scope p9c_ev_replay
    p9c_ext p9c_bin p9c_tfplan
    p9c_ob_ext_assump p9c_ctx_ext_assump
    p9c_m_sym p9c_m_wd p9c_has_env))
(assert (not (and
  (=> p9c_ok (and p9c_has_cfg p9c_id_match p9c_eng_scope p9c_ev_replay))
  (=> (and p9c_ok (not p9c_ext))
      (and (not p9c_ob_ext_assump) (not p9c_ctx_ext_assump)))
  (=> (and p9c_ok (or p9c_bin p9c_tfplan))
      (and (not p9c_m_sym) p9c_m_wd p9c_has_env))
  (=> (and p9c_ok p9c_ext)
      (and p9c_m_wd p9c_has_env p9c_ob_ext_assump)))))
(echo "OBLIGATION:proof_9c_tofu_receipt_binding")
(check-sat)
(pop)

; ---------------------------------------------------------------------------
; Proof 9d: Quint receipt obligation binding & model-change gating soundness
; ---------------------------------------------------------------------------
; Models internal/receipt/verify.go:obligationMatchesBuiltinBinding and
; internal/migrate/verify.go:checkQuintGateAtCommit for quint.spec.verify and
; quint.spec.anti_drift obligations:
;   - ProofConfig.QuintDir must be set (has_quint_dir),
;   - engine must be "quint" (engine_is_quint),
;   - scope must be "quint-spec/v1" (scope_is_quint),
;   - evidence.kind must be solver_result (ev_is_solver_result), never
;     checked_proof_certificate (ev_is_checked_cert),
;   - any disclosed model_changes (or model_changed_since_base assumption)
;     requires explicit owner approval before automated acceptance as
;     pg_proven / complete_for_scope=true.

(define-fun quint_binding_ok
  ((has_quint_dir Bool)
   (engine_is_quint Bool)
   (scope_is_quint Bool)
   (ev_is_solver_result Bool)
   (ev_is_checked_cert Bool)
   (model_changes_present Bool)
   (owner_approved Bool)) Bool
  (and has_quint_dir
       engine_is_quint
       scope_is_quint
       ev_is_solver_result
       (not ev_is_checked_cert)
       (=> model_changes_present owner_approved)))

(define-fun quint_verify_step_outcome
  ((head_outcome ProofGateOutcome)
   (model_changes_present Bool)
   (owner_approved Bool)) ProofGateOutcome
  (ite (and (= head_outcome pg_proven) model_changes_present (not owner_approved))
       pg_unknown
       head_outcome))

(define-fun quint_verify_step_complete
  ((head_outcome ProofGateOutcome)
   (model_changes_present Bool)
   (owner_approved Bool)) Bool
  (and (= (quint_verify_step_outcome head_outcome model_changes_present owner_approved) pg_proven)
       (=> model_changes_present owner_approved)))

(define-fun quint_effective_receipt_scope
  ((orig_scope ReceiptScope)
   (model_changes_present Bool)
   (owner_approved Bool)) ReceiptScope
  (ite (and (= orig_scope rs_complete) model_changes_present (not owner_approved))
       rs_manifest_unmet
       orig_scope))

(push)
(declare-const c9d_has_dir Bool)
(declare-const c9d_engine Bool)
(declare-const c9d_scope Bool)
(declare-const c9d_solver Bool)
(declare-const c9d_cert Bool)
(declare-const c9d_outcome ProofGateOutcome)
(declare-const c9d_prov ReceiptProvenance)
(declare-const c9d_complete Bool)
(assert (quint_binding_ok c9d_has_dir c9d_engine c9d_scope c9d_solver c9d_cert false false))
(assert (proof_cert_obligation_accepted c9d_outcome c9d_prov c9d_complete))
(assert (quint_binding_ok true true true true false true true))
(assert (not (quint_binding_ok true true true true false true false)))
(assert (= (quint_verify_step_outcome pg_proven true false) pg_unknown))
(assert (not (quint_verify_step_complete pg_proven true false)))
(assert (= (quint_effective_receipt_scope rs_complete true false) rs_manifest_unmet))
(assert (= (quint_effective_receipt_scope rs_complete true true) rs_complete))
(echo "OBLIGATION:ctx_9d_quint_binding_witness")
(check-sat)
(pop)

(push)
(declare-const p9d_has_dir Bool)
(declare-const p9d_engine Bool)
(declare-const p9d_scope Bool)
(declare-const p9d_solver Bool)
(declare-const p9d_cert Bool)
(declare-const p9d_model_changed Bool)
(declare-const p9d_owner_approved Bool)
(declare-const p9d_outcome ProofGateOutcome)
(declare-const p9d_prov ReceiptProvenance)
(declare-const p9d_complete Bool)
(declare-const p9d_head_outcome ProofGateOutcome)
(declare-const p9d_receipt_scope ReceiptScope)
(assert (not
  (and
    (=> (and (quint_binding_ok p9d_has_dir p9d_engine p9d_scope p9d_solver p9d_cert
                               p9d_model_changed p9d_owner_approved)
             (proof_cert_obligation_accepted p9d_outcome p9d_prov p9d_complete))
        (and p9d_has_dir
             p9d_engine
             p9d_scope
             p9d_solver
             (not p9d_cert)
             (=> p9d_model_changed p9d_owner_approved)
             (= p9d_outcome pg_proven)
             (= p9d_prov rp_verified)
             p9d_complete))
    (=> (and p9d_model_changed (not p9d_owner_approved))
        (and (not (quint_binding_ok p9d_has_dir p9d_engine p9d_scope p9d_solver p9d_cert
                                    p9d_model_changed p9d_owner_approved))
             (not (= (quint_verify_step_outcome p9d_head_outcome p9d_model_changed p9d_owner_approved) pg_proven))
             (not (quint_verify_step_complete p9d_head_outcome p9d_model_changed p9d_owner_approved))
             (not (= (quint_effective_receipt_scope p9d_receipt_scope p9d_model_changed p9d_owner_approved) rs_complete))))
    (= (quint_verify_step_outcome pg_disproven p9d_model_changed p9d_owner_approved) pg_disproven))))
(echo "OBLIGATION:proof_9d_quint_receipt_binding")
(check-sat)
(pop)

; ---------------------------------------------------------------------------
; Proof 9e: Verus and Kani (rustproof) receipt obligation binding (model-level)
; ---------------------------------------------------------------------------
; Model-level receipt-binding invariant (consistent with Proofs 9c and 9d; not
; an equivalence proof derived directly from the Go replay implementation) for
; verus.*, kani.*, and rustproof.* obligations:
;   - rustproof.* cannot be accepted as a proven obligation (anti-drift only),
;   - verus.* / kani.* require matching ProofConfig dir (has_dir), matching
;     engine/scope (engine_ok, scope_ok), method working_dir_command (method_ok),
;     evidence.kind checked_proof_certificate (ev_checked_cert), and non-empty
;     evidence.digest (has_digest),
;   - allow_environmental_skip never bypasses replay for rustproof receipts
;     (not env_skip_bypass).

(define-fun rustproof_binding_ok
  ((is_rustproof_prefix Bool)
   (has_dir Bool)
   (engine_ok Bool)
   (scope_ok Bool)
   (method_ok Bool)
   (ev_checked_cert Bool)
   (has_digest Bool)
   (env_skip_bypass Bool)) Bool
  (and (not is_rustproof_prefix)
       has_dir
       engine_ok
       scope_ok
       method_ok
       ev_checked_cert
       has_digest
       (not env_skip_bypass)))

(push)
(declare-const c9e_rustproof_prefix Bool)
(declare-const c9e_has_dir Bool)
(declare-const c9e_engine_ok Bool)
(declare-const c9e_scope_ok Bool)
(declare-const c9e_method_ok Bool)
(declare-const c9e_checked_cert Bool)
(declare-const c9e_has_digest Bool)
(declare-const c9e_env_skip Bool)
(declare-const c9e_outcome ProofGateOutcome)
(declare-const c9e_prov ReceiptProvenance)
(declare-const c9e_complete Bool)
(assert (rustproof_binding_ok c9e_rustproof_prefix c9e_has_dir c9e_engine_ok c9e_scope_ok c9e_method_ok c9e_checked_cert c9e_has_digest c9e_env_skip))
(assert (proof_cert_obligation_accepted c9e_outcome c9e_prov c9e_complete))
(echo "OBLIGATION:ctx_9e_rustproof_binding_witness")
(check-sat)
(pop)

(push)
(declare-const p9e_rustproof_prefix Bool)
(declare-const p9e_has_dir Bool)
(declare-const p9e_engine_ok Bool)
(declare-const p9e_scope_ok Bool)
(declare-const p9e_method_ok Bool)
(declare-const p9e_checked_cert Bool)
(declare-const p9e_has_digest Bool)
(declare-const p9e_env_skip Bool)
(declare-const p9e_outcome ProofGateOutcome)
(declare-const p9e_prov ReceiptProvenance)
(declare-const p9e_complete Bool)
(assert (not
  (=> (and (rustproof_binding_ok p9e_rustproof_prefix p9e_has_dir p9e_engine_ok p9e_scope_ok p9e_method_ok p9e_checked_cert p9e_has_digest p9e_env_skip)
           (proof_cert_obligation_accepted p9e_outcome p9e_prov p9e_complete))
      (and (not p9e_rustproof_prefix)
           p9e_has_dir
           p9e_engine_ok
           p9e_scope_ok
           p9e_method_ok
           p9e_checked_cert
           p9e_has_digest
           (not p9e_env_skip)
           (= p9e_outcome pg_proven)
           (= p9e_prov rp_verified)
           p9e_complete))))
(echo "OBLIGATION:proof_9e_rustproof_receipt_binding")
(check-sat)
(pop)

; ---------------------------------------------------------------------------
; Proof 9f: Cedar & OPA/Rego policy-diff receipt obligation binding soundness
; ---------------------------------------------------------------------------
; Note: Proof 9f is a model-level receipt-binding invariant (consistent with
; Proofs 9c, 9d, and 9e), not an equivalence proof derived from Go replay logic.
; Models internal/receipt/verify.go:obligationMatchesBuiltinBinding,
; policyDiffBindingReasons, and non-skippable receiptHasPolicyDiff for
; policydiff.* / policy-diff:* obligations:
;   - ProofConfig.PolicyDiffPath must be set (has_policy_diff_cfg),
;   - obligation ID matches bound config (ob_id_matches),
;   - engine is "latis-policy-diff" and scope is "policy-containment/v1"
;     (engine_and_scope_ok),
;   - method is symbolic_containment (method_symbolic),
;   - evidence.kind is replayable_obligation (ev_replayable),
;   - obligation & evidence digests are non-empty (has_digests),
;   - every changed .cedar/.rego file is covered by policy_diff_path/format,
;   - environmental skip never satisfies a policy-diff receipt (not env_skipped),
;   - any unsupported construct forces complete_for_scope=false and pg_unknown,
;   - pg_proven requires complete_for_scope, zero unsupported constructs, and no counterexample,
;   - pg_disproven requires a verified evaluator-reproducible counterexample.

(define-fun policydiff_binding_ok
  ((has_policy_diff_cfg Bool)
   (ob_id_matches Bool)
   (engine_and_scope_ok Bool)
   (method_symbolic Bool)
   (ev_replayable Bool)
   (has_digests Bool)
   (has_policy_changes Bool)
   (all_policy_changes_covered Bool)
   (env_skipped Bool)
   (has_unsupported Bool)
   (complete_for_scope Bool)
   (outcome ProofGateOutcome)
   (has_verified_ce Bool)) Bool
  (and has_policy_diff_cfg
       ob_id_matches
       engine_and_scope_ok
       method_symbolic
       ev_replayable
       has_digests
       (=> has_policy_changes all_policy_changes_covered)
       (not env_skipped)
       (=> has_unsupported
           (and (not complete_for_scope)
                (= outcome pg_unknown)))
       (=> (= outcome pg_disproven)
           has_verified_ce)
       (=> (= outcome pg_proven)
           (and complete_for_scope
                (not has_unsupported)
                (not has_verified_ce)))))

; Context 9f: Reachability witnesses for valid proven policy-diff binding and rejected bypasses.
(push)
(assert (and
  (policydiff_binding_ok true true true true true true true true false false true pg_proven false)
  (not (policydiff_binding_ok false true true true true true true true false false true pg_proven false))
  (not (policydiff_binding_ok true true true true true true true false false false true pg_proven false))
  (not (policydiff_binding_ok true true true true true true true true true false true pg_proven false))
  (not (policydiff_binding_ok true true true true true true true true false true true pg_proven false))))
(echo "OBLIGATION:ctx_9f_policydiff_binding_witness")
(check-sat)
(pop)

; Proof 9f: policydiff.* / policy-diff:* acceptance enforces binding, coverage, non-skippability, and fail-closed outcomes.
(push)
(declare-const p9f_has_cfg Bool)
(declare-const p9f_id_match Bool)
(declare-const p9f_eng_scope Bool)
(declare-const p9f_method_sym Bool)
(declare-const p9f_ev_replay Bool)
(declare-const p9f_digests Bool)
(declare-const p9f_has_changes Bool)
(declare-const p9f_covered Bool)
(declare-const p9f_env_skip Bool)
(declare-const p9f_unsupported Bool)
(declare-const p9f_complete Bool)
(declare-const p9f_outcome ProofGateOutcome)
(declare-const p9f_verified_ce Bool)
(define-fun p9f_ok () Bool
  (policydiff_binding_ok
    p9f_has_cfg p9f_id_match p9f_eng_scope p9f_method_sym p9f_ev_replay p9f_digests
    p9f_has_changes p9f_covered p9f_env_skip
    p9f_unsupported p9f_complete p9f_outcome p9f_verified_ce))
(assert (not (and
  (=> p9f_ok (and p9f_has_cfg p9f_id_match p9f_eng_scope p9f_method_sym p9f_ev_replay p9f_digests (not p9f_env_skip)))
  (=> (and p9f_ok p9f_has_changes) p9f_covered)
  (=> (and p9f_ok p9f_unsupported) (and (not p9f_complete) (= p9f_outcome pg_unknown)))
  (=> (and p9f_ok (= p9f_outcome pg_proven)) (and p9f_complete (not p9f_unsupported) (not p9f_verified_ce)))
  (=> (and p9f_ok (= p9f_outcome pg_disproven)) p9f_verified_ce))))
(echo "OBLIGATION:proof_9f_policydiff_receipt_binding")
(check-sat)
(pop)

; ---------------------------------------------------------------------------
; Proof 10a: Rollout lifecycle separation & fail-closed runtime verification
; ---------------------------------------------------------------------------
; Models internal/fleet/fleet.go (repo finalization) and
; internal/fleet/rollout.go (VerifyRollout fail-closed promotion).
;   - Unresolved live-infra steps (live_steps > 0) never conflate into repo_completed.
;   - Promoting awaiting_rollout -> runtime_verified requires a valid, non-future,
;     fresh (now_ts - obs_ts <= max_age, max_age > 0), post-commit (obs_ts >= commit_ts),
;     reachable (targets_probed > 0, unreachable == 0, reachable == targets_probed),
;     zero-finding (remaining_findings == 0), digest-bound live probe observation.
;   - Model-level scope: persisted-target unioning, HEAD binding before/after probing,
;     vantage pinning, capture-before-probe timestamping, and atomic artifact persistence
;     are enforced by Go invariants and tests in internal/fleet/{rollout,invariants}.go.

(define-fun fleet_finalize_repo_status
  ((has_failed Bool)
   (has_plateau Bool)
   (has_deferred Bool)
   (live_steps Int)) FleetRepoStatus
  (ite has_failed repo_failed
  (ite has_plateau repo_plateau
  (ite has_deferred repo_budget_deferred
  (ite (> live_steps 0) repo_awaiting_rollout
       repo_completed)))))

(define-fun rollout_can_verify
  ((prev_status FleetRepoStatus)
   (ts_valid Bool)
   (obs_ts Int)
   (now_ts Int)
   (commit_ts Int)
   (max_age Int)
   (targets_probed Int)
   (reachable Int)
   (unreachable Int)
   (remaining_findings Int)
   (has_digest Bool)) Bool
  (and (or (= prev_status repo_awaiting_rollout)
           (= prev_status repo_runtime_verified))
       ts_valid
       (> max_age 0)
       (<= obs_ts now_ts)
       (<= (- now_ts obs_ts) max_age)
       (>= obs_ts commit_ts)
       (> targets_probed 0)
       (= unreachable 0)
       (= reachable targets_probed)
       (= remaining_findings 0)
       has_digest))

(define-fun rollout_next_status
  ((prev_status FleetRepoStatus)
   (ts_valid Bool)
   (obs_ts Int)
   (now_ts Int)
   (commit_ts Int)
   (max_age Int)
   (targets_probed Int)
   (reachable Int)
   (unreachable Int)
   (remaining_findings Int)
   (has_digest Bool)) FleetRepoStatus
  (ite (or (= prev_status repo_awaiting_rollout)
           (= prev_status repo_runtime_verified))
       (ite (rollout_can_verify prev_status ts_valid obs_ts now_ts commit_ts max_age
                                targets_probed reachable unreachable remaining_findings has_digest)
            repo_runtime_verified
            repo_awaiting_rollout)
       prev_status))

; Context 10a: Reachability witness for awaiting_rollout, completed, stale rejection, and runtime_verified.
(push)
(assert (and
  (= (fleet_finalize_repo_status false false false 1) repo_awaiting_rollout)
  (= (fleet_finalize_repo_status false false false 0) repo_completed)
  (= (rollout_next_status repo_awaiting_rollout true 120 150 100 900 2 2 0 0 true) repo_runtime_verified)
  (= (rollout_next_status repo_awaiting_rollout true 100 1100 50 900 2 2 0 0 true) repo_awaiting_rollout)))
(echo "OBLIGATION:ctx_10a_rollout_witness")
(check-sat)
(pop)

; Proof 10a: Fail-closed rollout lifecycle soundness.
(push)
(declare-const p10a_failed Bool)
(declare-const p10a_plateau Bool)
(declare-const p10a_deferred Bool)
(declare-const p10a_live_steps Int)
(declare-const p10a_prev FleetRepoStatus)
(declare-const p10a_ts_valid Bool)
(declare-const p10a_obs_ts Int)
(declare-const p10a_now_ts Int)
(declare-const p10a_commit_ts Int)
(declare-const p10a_max_age Int)
(declare-const p10a_probed Int)
(declare-const p10a_reachable Int)
(declare-const p10a_unreachable Int)
(declare-const p10a_findings Int)
(declare-const p10a_has_digest Bool)

(define-fun p10a_final () FleetRepoStatus
  (fleet_finalize_repo_status p10a_failed p10a_plateau p10a_deferred p10a_live_steps))

(define-fun p10a_next () FleetRepoStatus
  (rollout_next_status p10a_prev p10a_ts_valid p10a_obs_ts p10a_now_ts p10a_commit_ts p10a_max_age
                       p10a_probed p10a_reachable p10a_unreachable p10a_findings p10a_has_digest))

(assert (not
  (and
    ; 1. Unresolved live-infra steps never conflate into repo_completed.
    (=> (> p10a_live_steps 0)
        (not (= p10a_final repo_completed)))
    (=> (and (not p10a_failed) (not p10a_plateau) (not p10a_deferred) (> p10a_live_steps 0))
        (= p10a_final repo_awaiting_rollout))
    ; 2. Reaching runtime_verified implies every freshness, commit-order, reachability,
    ;    zero-finding, digest, and lifecycle precondition holds.
    (=> (= p10a_next repo_runtime_verified)
        (and (or (= p10a_prev repo_awaiting_rollout) (= p10a_prev repo_runtime_verified))
             p10a_ts_valid
             (> p10a_max_age 0)
             (<= p10a_obs_ts p10a_now_ts)
             (<= (- p10a_now_ts p10a_obs_ts) p10a_max_age)
             (>= p10a_obs_ts p10a_commit_ts)
             (> p10a_probed 0)
             (= p10a_unreachable 0)
             (= p10a_reachable p10a_probed)
             (= p10a_findings 0)
             p10a_has_digest))
    ; 3. Stale, pre-commit, future, missing-timestamp, unreachable, zero-target, or
    ;    finding-bearing probes downgrade or hold awaiting_rollout (never runtime_verified).
    (=> (and (or (= p10a_prev repo_awaiting_rollout) (= p10a_prev repo_runtime_verified))
             (or (not p10a_ts_valid)
                 (<= p10a_max_age 0)
                 (> p10a_obs_ts p10a_now_ts)
                 (> (- p10a_now_ts p10a_obs_ts) p10a_max_age)
                 (< p10a_obs_ts p10a_commit_ts)
                 (<= p10a_probed 0)
                 (> p10a_unreachable 0)
                 (< p10a_reachable p10a_probed)
                 (> p10a_findings 0)
                 (not p10a_has_digest)))
        (= p10a_next repo_awaiting_rollout))
    ; 4. Non-rollout statuses (failed, plateau, budget_deferred, pending, completed) are never promoted.
    (=> (and (not (= p10a_prev repo_awaiting_rollout))
             (not (= p10a_prev repo_runtime_verified)))
        (= p10a_next p10a_prev)))))
(echo "OBLIGATION:proof_10a_rollout_lifecycle_soundness")
(check-sat)
(pop)

; ---------------------------------------------------------------------------
; Proof 10b: Distributed task lease exclusivity, fencing monotonicity, and
; shared budget reservation conservation (model-level invariant)
; ---------------------------------------------------------------------------
; Note: Consistent with Proofs 9c and 9d, Proof 10b is a model-level invariant
; verifying the encoded lease admission, fencing, and reconciliation predicates
; (including ReleaseLease failing closed on expired leases and ReconcileTaskResult
; allowing actual committed usage > reserved whenever remaining active budget fits),
; rather than an automated equivalence proof extracted from Go source.
; Source: internal/fleet/lease.go (ClaimTask, RenewLease, CompleteTask,
;         ReconcileTaskResult, ReleaseLease, ReapExpiredLeases),
;         internal/fleet/invariants.go (Checkpoint.ValidateInvariants),
;         formal/fleet_concurrency.qnt

(define-fun lease_max_budget_int () Int
  9223372036854775807)

(define-fun lease_dim_fits ((limit Int) (used Int) (reserved Int) (add Int)) Bool
  (and (<= (+ used reserved add) lease_max_budget_int)
       (or (= limit 0)
           (<= (+ used reserved add) limit))))

(define-fun can_claim_lease
  ((has_active Bool)
   (lease_expired Bool)
   (used_repos Int) (res_repos Int) (req_repos Int) (max_repos Int)
   (used_steps Int) (res_steps Int) (req_steps Int) (max_steps Int)
   (used_prs Int)   (res_prs Int)   (req_prs Int)   (max_prs Int)) Bool
  (and (or (not has_active) lease_expired)
       (lease_dim_fits max_repos used_repos res_repos req_repos)
       (lease_dim_fits max_steps used_steps res_steps req_steps)
       (lease_dim_fits max_prs used_prs res_prs req_prs)))

(define-fun lease_next_token ((prev_next Int)) Int
  (+ prev_next 1))

; Applies uniformly to RenewLease, CompleteTask, ReconcileTaskResult, and ReleaseLease:
; expired, unowned, zero, or mismatched fencing tokens all fail closed.
(define-fun fencing_accept
  ((has_active Bool)
   (lease_expired Bool)
   (owner_matches Bool)
   (supplied_token Int)
   (current_token Int)) Bool
  (and has_active
       (not lease_expired)
       owner_matches
       (> supplied_token 0)
       (= supplied_token current_token)))

; ReconcileTaskResult permits committed usage to differ from (including exceed) the
; lease's own reservation as long as used + other_unexpired_reserved + committed <= max.
(define-fun can_reconcile_lease
  ((has_active Bool)
   (lease_expired Bool)
   (owner_matches Bool)
   (supplied_token Int)
   (current_token Int)
   (used_repos Int) (other_res_repos Int) (commit_repos Int) (max_repos Int)
   (used_steps Int) (other_res_steps Int) (commit_steps Int) (max_steps Int)
   (used_prs Int)   (other_res_prs Int)   (commit_prs Int)   (max_prs Int)) Bool
  (and (fencing_accept has_active lease_expired owner_matches supplied_token current_token)
       (lease_dim_fits max_repos used_repos other_res_repos commit_repos)
       (lease_dim_fits max_steps used_steps other_res_steps commit_steps)
       (lease_dim_fits max_prs used_prs other_res_prs commit_prs)))

; Context 10b: Reachability witnesses for valid claim, conflict denial, budget denial,
; reclaim, stale/expired rejection (including ReleaseLease), and over-reserved reconcile fitting budget.
(push)
(assert (and
  (can_claim_lease false false 0 0 1 2 0 0 1 4 0 0 1 2)
  (not (can_claim_lease true false 0 0 1 2 0 0 1 4 0 0 1 2))
  (can_claim_lease true true 0 0 1 2 0 0 1 4 0 0 1 2)
  (not (can_claim_lease false false 1 1 1 2 0 0 1 4 0 0 0 2))
  (fencing_accept true false true (lease_next_token 0) 1)
  (not (fencing_accept true false true 1 (lease_next_token 1)))
  (not (fencing_accept true true true 2 2))
  ; Committed steps = 2 > reserved = 1 succeeds when remaining active budget (max=4) allows it,
  ; and fails when it would exceed max=4 alongside sibling reserved steps = 3.
  (can_reconcile_lease true false true 2 2 0 0 1 2 0 1 2 4 0 0 1 2)
  (not (can_reconcile_lease true false true 2 2 0 0 1 2 0 3 2 4 0 0 1 2))
  ; Unlimited (limit=0) dimensions still reject 64-bit integer overflow.
  (not (can_claim_lease false false 9223372036854775806 0 2 0 0 0 1 0 0 0 0 0))
  (not (can_reconcile_lease true false true 2 2 0 0 1 0 9223372036854775806 0 2 0 0 0 0 0))))
(echo "OBLIGATION:ctx_10b_lease_witness")
(check-sat)
(pop)

; Proof 10b: Lease mutual exclusion, strictly monotonic fencing tokens, stale/expired rejection,
; and budget conservation across claim and reconcile (allowing actual > reserved within budget).
(push)
(declare-const p10b_has_active Bool)
(declare-const p10b_expired Bool)
(declare-const p10b_owner_ok Bool)
(declare-const p10b_prev_next Int)
(declare-const p10b_supplied_tok Int)
(declare-const p10b_cur_tok Int)
(declare-const p10b_used_repos Int)
(declare-const p10b_res_repos Int)
(declare-const p10b_req_repos Int)
(declare-const p10b_max_repos Int)
(declare-const p10b_commit_repos Int)
(declare-const p10b_used_steps Int)
(declare-const p10b_res_steps Int)
(declare-const p10b_req_steps Int)
(declare-const p10b_max_steps Int)
(declare-const p10b_commit_steps Int)
(declare-const p10b_used_prs Int)
(declare-const p10b_res_prs Int)
(declare-const p10b_req_prs Int)
(declare-const p10b_max_prs Int)
(declare-const p10b_commit_prs Int)

(assert (>= p10b_prev_next 0))
(assert (>= p10b_supplied_tok 0))
(assert (>= p10b_cur_tok 0))
(assert (<= p10b_cur_tok p10b_prev_next))
(assert (>= p10b_used_repos 0))
(assert (>= p10b_res_repos 0))
(assert (>= p10b_req_repos 0))
(assert (>= p10b_max_repos 0))
(assert (>= p10b_commit_repos 0))
(assert (>= p10b_used_steps 0))
(assert (>= p10b_res_steps 0))
(assert (>= p10b_req_steps 0))
(assert (>= p10b_max_steps 0))
(assert (>= p10b_commit_steps 0))
(assert (>= p10b_used_prs 0))
(assert (>= p10b_res_prs 0))
(assert (>= p10b_req_prs 0))
(assert (>= p10b_max_prs 0))
(assert (>= p10b_commit_prs 0))

(define-fun p10b_can_claim () Bool
  (can_claim_lease
    p10b_has_active p10b_expired
    p10b_used_repos p10b_res_repos p10b_req_repos p10b_max_repos
    p10b_used_steps p10b_res_steps p10b_req_steps p10b_max_steps
    p10b_used_prs p10b_res_prs p10b_req_prs p10b_max_prs))

(define-fun p10b_can_reconcile () Bool
  (can_reconcile_lease
    p10b_has_active p10b_expired p10b_owner_ok p10b_supplied_tok p10b_cur_tok
    p10b_used_repos p10b_res_repos p10b_commit_repos p10b_max_repos
    p10b_used_steps p10b_res_steps p10b_commit_steps p10b_max_steps
    p10b_used_prs p10b_res_prs p10b_commit_prs p10b_max_prs))

(define-fun p10b_reclaim_tok () Int
  (lease_next_token p10b_prev_next))

(assert (not (and
  ; 1. Unexpired active lease can never be double-claimed.
  (=> (and p10b_has_active (not p10b_expired))
      (not p10b_can_claim))
  ; 2. Every accepted claim prevents 64-bit overflow (even when limit=0) and respects bounded limits.
  (=> p10b_can_claim
      (and (<= (+ p10b_used_repos p10b_res_repos p10b_req_repos) lease_max_budget_int)
           (<= (+ p10b_used_steps p10b_res_steps p10b_req_steps) lease_max_budget_int)
           (<= (+ p10b_used_prs p10b_res_prs p10b_req_prs) lease_max_budget_int)
           (=> (> p10b_max_repos 0) (<= (+ p10b_used_repos p10b_res_repos p10b_req_repos) p10b_max_repos))
           (=> (> p10b_max_steps 0) (<= (+ p10b_used_steps p10b_res_steps p10b_req_steps) p10b_max_steps))
           (=> (> p10b_max_prs 0)   (<= (+ p10b_used_prs p10b_res_prs p10b_req_prs) p10b_max_prs))))
  ; 3. Allocated token is strictly positive and strictly greater than prior high-water mark,
  ;    and any previously issued token (<= p10b_prev_next) is rejected after reclaim.
  (> p10b_reclaim_tok 0)
  (> p10b_reclaim_tok p10b_prev_next)
  (=> (<= p10b_supplied_tok p10b_prev_next)
      (not (fencing_accept true false p10b_owner_ok p10b_supplied_tok p10b_reclaim_tok)))
  ; 4. Expired, unowned, zero, or mismatched tokens are always rejected (including ReleaseLease).
  (=> (fencing_accept p10b_has_active p10b_expired p10b_owner_ok p10b_supplied_tok p10b_cur_tok)
      (and p10b_has_active
           (not p10b_expired)
           p10b_owner_ok
           (> p10b_supplied_tok 0)
           (= p10b_supplied_tok p10b_cur_tok)))
  ; 5. Reconcile prevents 64-bit overflow (even when limit=0), preserves budget conservation
  ;    even when actual committed usage exceeds the lease's own reservation, and fails closed
  ;    whenever remaining active budget would overflow.
  (=> p10b_can_reconcile
      (and (fencing_accept p10b_has_active p10b_expired p10b_owner_ok p10b_supplied_tok p10b_cur_tok)
           (<= (+ (+ p10b_used_repos p10b_commit_repos) p10b_res_repos) lease_max_budget_int)
           (<= (+ (+ p10b_used_steps p10b_commit_steps) p10b_res_steps) lease_max_budget_int)
           (<= (+ (+ p10b_used_prs p10b_commit_prs) p10b_res_prs) lease_max_budget_int)
           (=> (> p10b_max_repos 0) (<= (+ (+ p10b_used_repos p10b_commit_repos) p10b_res_repos) p10b_max_repos))
           (=> (> p10b_max_steps 0) (<= (+ (+ p10b_used_steps p10b_commit_steps) p10b_res_steps) p10b_max_steps))
           (=> (> p10b_max_prs 0)   (<= (+ (+ p10b_used_prs p10b_commit_prs) p10b_res_prs) p10b_max_prs))))
  ; 6. When committed usage <= reserved, a valid claim's budget guarantees reconciliation fits.
  (=> (and p10b_can_claim
           (<= p10b_commit_repos p10b_req_repos)
           (<= p10b_commit_steps p10b_req_steps)
           (<= p10b_commit_prs p10b_req_prs))
      (and (=> (> p10b_max_repos 0) (<= (+ (+ p10b_used_repos p10b_commit_repos) p10b_res_repos) p10b_max_repos))
           (=> (> p10b_max_steps 0) (<= (+ (+ p10b_used_steps p10b_commit_steps) p10b_res_steps) p10b_max_steps))
           (=> (> p10b_max_prs 0)   (<= (+ (+ p10b_used_prs p10b_commit_prs) p10b_res_prs) p10b_max_prs)))))))
(echo "OBLIGATION:proof_10b_lease_fencing_budget_soundness")
(check-sat)
(pop)
