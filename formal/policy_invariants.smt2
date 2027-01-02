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
