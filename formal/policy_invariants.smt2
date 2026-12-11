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

; Proof 1d: OpenSSH 10.6 allowlist & WarnWeakCrypto fail-closed soundness and monotonicity:
;   - Obsolete @openssh.com ML-DSA names (both plain and -cert-v01@openssh.com) and
;     unrecognized names outside the allowlist are never compliant under any profile.
;   - WarnWeakCrypto disabled state (no, false, no-pq-kex) is never compliant under any profile.
;   - Allowlisted SSH ML-DSA compliance obeys cnsa-2.0 => quantum-leap-2027 => nsa-hybrid-2026.
(declare-datatype SSHMLDSAClass (
  (mldsa_allowlisted)
  (mldsa_obsolete_openssh_com)
  (mldsa_unknown)
))

(declare-datatype SSHWarnWeakCryptoState (
  (wwc_enabled)
  (wwc_disabled)
  (wwc_unknown)
))

(define-fun eval_ssh_mldsa ((p Profile) (cls SSHMLDSAClass) (lvl Int)) Posture
  (ite (= cls mldsa_allowlisted)
       (eval_pqc_sig p lvl)
       posture_quantum_vulnerable))

(define-fun eval_ssh_warn_weak_crypto ((st SSHWarnWeakCryptoState)) Posture
  (ite (= st wwc_disabled)
       posture_quantum_vulnerable
       posture_pqc_ready))

(push)
(declare-const p Profile)
(declare-const lvl Int)
(declare-const cls SSHMLDSAClass)

(assert (not
  (and
    (not (is_compliant_posture p (eval_ssh_mldsa p mldsa_obsolete_openssh_com lvl)))
    (not (is_compliant_posture p (eval_ssh_mldsa p mldsa_unknown lvl)))
    (not (is_compliant_posture p (eval_ssh_warn_weak_crypto wwc_disabled)))
    (=> (is_compliant_posture cnsa_2_0 (eval_ssh_mldsa cnsa_2_0 cls lvl))
        (is_compliant_posture quantum_leap_2027 (eval_ssh_mldsa quantum_leap_2027 cls lvl)))
    (=> (is_compliant_posture quantum_leap_2027 (eval_ssh_mldsa quantum_leap_2027 cls lvl))
        (is_compliant_posture nsa_hybrid_2026 (eval_ssh_mldsa nsa_hybrid_2026 cls lvl))))))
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
