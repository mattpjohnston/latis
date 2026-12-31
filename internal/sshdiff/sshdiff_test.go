package sshdiff_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/sshdiff"
	"github.com/mattpjohnston/latis/internal/testutil"
	"github.com/mattpjohnston/latis/internal/verify"
)

func TestParseEffectiveOutputCanonicalizationAndFailClosed(t *testing.T) {
	t.Parallel()

	t.Run("normalizes_synonyms_sorts_algorithms_and_ignores_blank_lines", func(t *testing.T) {
		t.Parallel()

		raw := strings.Join([]string{
			"",
			"  KexAlgorithms Curve25519-SHA256,MLKEM768x25519-SHA256,curve25519-sha256  ",
			"HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp384,SSH-ED25519",
			"PubkeyAcceptedKeyTypes ecdsa-sha2-nistp384,ssh-mldsa44-ed25519",
			"Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
			"MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
			"CASignatureAlgorithms ecdsa-sha2-nistp384,ssh-ed25519",
			"PermitRootLogin WITHOUT-PASSWORD",
			"PasswordAuthentication NO",
			"PermitEmptyPasswords no",
			"ChallengeResponseAuthentication NO",
			"AllowAgentForwarding yes",
			"AllowTcpForwarding ALL",
			"GatewayPorts ClientSpecified",
			"X11Forwarding no",
			"PermitUserEnvironment no",
			"StrictModes YES",
			"WarnWeakCrypto NO-PQ-KEX",
			"MaxAuthTries 4",
			"MaxSessions 0",
			"LoginGraceTime 60",
			"Port 22",
			"",
		}, "\r\n")

		got, err := sshdiff.ParseEffectiveOutput(raw)
		if err != nil {
			t.Fatalf("ParseEffectiveOutput unexpected error: %v", err)
		}

		if !slices.Equal(got.KexAlgorithms, []string{"curve25519-sha256", "mlkem768x25519-sha256"}) {
			t.Fatalf("KexAlgorithms = %v", got.KexAlgorithms)
		}
		if !slices.Equal(got.HostKeyAlgorithms, []string{"ecdsa-sha2-nistp384", "ssh-ed25519"}) {
			t.Fatalf("HostKeyAlgorithms = %v", got.HostKeyAlgorithms)
		}
		if !slices.Equal(got.PubkeyAcceptedAlgorithms, []string{"ecdsa-sha2-nistp384", "ssh-mldsa44-ed25519"}) {
			t.Fatalf("PubkeyAcceptedAlgorithms = %v", got.PubkeyAcceptedAlgorithms)
		}
		if got.PermitRootLogin != "prohibit-password" {
			t.Fatalf("PermitRootLogin = %q, want prohibit-password", got.PermitRootLogin)
		}
		if got.AllowTCPForwarding != "yes" {
			t.Fatalf("AllowTCPForwarding = %q, want yes", got.AllowTCPForwarding)
		}
		if got.GatewayPorts != "clientspecified" {
			t.Fatalf("GatewayPorts = %q, want clientspecified", got.GatewayPorts)
		}
		if got.KbdInteractiveAuthentication != "no" {
			t.Fatalf("KbdInteractiveAuthentication = %q, want no", got.KbdInteractiveAuthentication)
		}
		if got.WarnWeakCrypto != "no-pq-kex" {
			t.Fatalf("WarnWeakCrypto = %q, want no-pq-kex", got.WarnWeakCrypto)
		}
		if got.MaxAuthTries == nil || *got.MaxAuthTries != 4 {
			t.Fatalf("MaxAuthTries = %v, want 4", got.MaxAuthTries)
		}
		if got.MaxSessions == nil || *got.MaxSessions != 0 {
			t.Fatalf("MaxSessions = %v, want 0", got.MaxSessions)
		}
		if got.LoginGraceTime == nil || *got.LoginGraceTime != 60 {
			t.Fatalf("LoginGraceTime = %v, want 60", got.LoginGraceTime)
		}
		if !slices.Equal(got.Unmodeled["port"], []string{"22"}) {
			t.Fatalf("Unmodeled[port] = %v, want [22]", got.Unmodeled["port"])
		}
	})

	t.Run("normalizes_permit_user_environment_pattern_list_preserving_case", func(t *testing.T) {
		t.Parallel()

		got, err := sshdiff.ParseEffectiveOutput("PermitUserEnvironment LC_*, LANG, LANG\n")
		if err != nil {
			t.Fatalf("ParseEffectiveOutput(LANG,LC_*) unexpected error: %v", err)
		}
		if got.PermitUserEnvironment != "LANG,LC_*" {
			t.Fatalf("PermitUserEnvironment = %q, want %q", got.PermitUserEnvironment, "LANG,LC_*")
		}

		gotYes, err := sshdiff.ParseEffectiveOutput("PermitUserEnvironment YES\n")
		if err != nil || gotYes.PermitUserEnvironment != "yes" {
			t.Fatalf("PermitUserEnvironment YES = (%q, %v), want (yes, nil)", gotYes.PermitUserEnvironment, err)
		}
		gotNo, err := sshdiff.ParseEffectiveOutput("PermitUserEnvironment NO\n")
		if err != nil || gotNo.PermitUserEnvironment != "no" {
			t.Fatalf("PermitUserEnvironment NO = (%q, %v), want (no, nil)", gotNo.PermitUserEnvironment, err)
		}
	})

	t.Run("fails_closed_on_unrecognized_values_and_malformed_lines", func(t *testing.T) {
		t.Parallel()

		badInputs := []struct {
			name string
			raw  string
		}{
			{name: "missing_value", raw: "permitrootlogin"},
			{name: "unknown_permit_root_login", raw: "permitrootlogin key-only"},
			{name: "unknown_password_auth", raw: "passwordauthentication maybe"},
			{name: "unknown_permit_empty_passwords", raw: "permitemptypasswords 0"},
			{name: "unknown_kbd_interactive", raw: "kbdinteractiveauthentication pam"},
			{name: "unknown_allow_tcp_forwarding", raw: "allowtcpforwarding both"},
			{name: "unknown_gateway_ports", raw: "gatewayports external"},
			{name: "empty_permit_user_env_trailing_comma", raw: "permituserenvironment LANG,"},
			{name: "empty_permit_user_env_leading_comma", raw: "permituserenvironment ,LANG"},
			{name: "whitespace_in_permit_user_env_pattern", raw: "permituserenvironment LANG LC_*"},
			{name: "negated_permit_user_env_pattern", raw: "permituserenvironment !LD_*,*"},
			{name: "equals_in_permit_user_env_pattern", raw: "permituserenvironment LANG=C"},
			{name: "ambiguous_duplicate_yes_permit_user_env", raw: "permituserenvironment yes,yes"},
			{name: "ambiguous_duplicate_no_permit_user_env", raw: "permituserenvironment no,no"},
			{name: "control_char_in_permit_user_env_pattern", raw: "permituserenvironment LANG\x1f"},
			{name: "unknown_strict_modes", raw: "strictmodes relaxed"},
			{name: "unknown_warn_weak_crypto", raw: "warnweakcrypto kex-only"},
			{name: "negative_max_auth_tries", raw: "maxauthtries -1"},
			{name: "non_integer_login_grace_time", raw: "logingracetime 2m"},
			{name: "non_integer_max_sessions", raw: "maxsessions unlimited"},
			{name: "empty_kex_token", raw: "kexalgorithms mlkem768x25519-sha256,"},
			{name: "unexpanded_modifier_hostkey", raw: "hostkeyalgorithms +ssh-rsa"},
		}
		for _, tc := range badInputs {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if _, err := sshdiff.ParseEffectiveOutput(tc.raw); err == nil {
					t.Fatalf("expected ParseEffectiveOutput(%q) to fail closed, got nil error", tc.raw)
				}
			})
		}
	})
}

func TestCompareEffectiveModelsCapabilityLatticesAndAlgorithms(t *testing.T) {
	t.Parallel()

	hybridPol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}
	cnsaPol, err := policy.Default(string(policy.ProfileCNSA20))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name           string
		baseRaw        string
		headRaw        string
		pol            policy.Policy
		opts           sshdiff.CompareOptions
		wantOutcome    model.CheckOutcome
		wantDirective  string
		wantAuthorized int
	}{
		{
			name:        "permit_root_login_tightening_yes_to_prohibit_password",
			baseRaw:     "permitrootlogin yes",
			headRaw:     "permitrootlogin without-password",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "permit_root_login_expansion_no_to_forced_commands",
			baseRaw:       "permitrootlogin no",
			headRaw:       "permitrootlogin forced-commands-only",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permitrootlogin",
		},
		{
			name:          "permit_root_login_expansion_forced_commands_to_prohibit_password",
			baseRaw:       "permitrootlogin forced-commands-only",
			headRaw:       "permitrootlogin prohibit-password",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permitrootlogin",
		},
		{
			name:          "permit_root_login_expansion_prohibit_password_to_yes",
			baseRaw:       "permitrootlogin prohibit-password",
			headRaw:       "permitrootlogin yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permitrootlogin",
		},
		{
			name:          "allow_tcp_forwarding_incomparable_local_to_remote_is_regression",
			baseRaw:       "allowtcpforwarding local",
			headRaw:       "allowtcpforwarding remote",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "allowtcpforwarding",
		},
		{
			name:          "allow_tcp_forwarding_incomparable_remote_to_local_is_regression",
			baseRaw:       "allowtcpforwarding remote",
			headRaw:       "allowtcpforwarding local",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "allowtcpforwarding",
		},
		{
			name:        "allow_tcp_forwarding_all_to_local_is_subset",
			baseRaw:     "allowtcpforwarding all",
			headRaw:     "allowtcpforwarding local",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "gateway_ports_no_to_clientspecified_is_regression",
			baseRaw:       "gatewayports no",
			headRaw:       "gatewayports clientspecified",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "gatewayports",
		},
		{
			name:          "gateway_ports_clientspecified_to_yes_is_regression",
			baseRaw:       "gatewayports clientspecified",
			headRaw:       "gatewayports yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "gatewayports",
		},
		{
			name:          "password_authentication_no_to_yes_is_regression",
			baseRaw:       "passwordauthentication no",
			headRaw:       "passwordauthentication yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "passwordauthentication",
		},
		{
			name:          "permit_empty_passwords_no_to_yes_is_regression",
			baseRaw:       "permitemptypasswords no",
			headRaw:       "permitemptypasswords yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permitemptypasswords",
		},
		{
			name:          "kbd_interactive_no_to_yes_is_regression",
			baseRaw:       "kbdinteractiveauthentication no",
			headRaw:       "kbdinteractiveauthentication yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "kbdinteractiveauthentication",
		},
		{
			name:          "allow_agent_forwarding_no_to_yes_is_regression",
			baseRaw:       "allowagentforwarding no",
			headRaw:       "allowagentforwarding yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "allowagentforwarding",
		},
		{
			name:          "x11_forwarding_no_to_yes_is_regression",
			baseRaw:       "x11forwarding no",
			headRaw:       "x11forwarding yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "x11forwarding",
		},
		{
			name:          "permit_user_environment_no_to_yes_is_regression",
			baseRaw:       "permituserenvironment no",
			headRaw:       "permituserenvironment yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:          "permit_user_environment_no_to_pattern_is_regression",
			baseRaw:       "permituserenvironment no",
			headRaw:       "permituserenvironment LANG",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:          "permit_user_environment_pattern_to_yes_is_regression",
			baseRaw:       "permituserenvironment LANG",
			headRaw:       "permituserenvironment yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:          "permit_user_environment_adding_ld_preload_is_regression",
			baseRaw:       "permituserenvironment LANG,LC_*",
			headRaw:       "permituserenvironment LANG,LC_*,LD_PRELOAD",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:          "permit_user_environment_adding_wildcard_is_regression",
			baseRaw:       "permituserenvironment LANG",
			headRaw:       "permituserenvironment LANG,LC_*",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:          "permit_user_environment_case_change_is_regression",
			baseRaw:       "permituserenvironment LANG",
			headRaw:       "permituserenvironment lang",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:          "permit_user_environment_single_char_wildcard_to_star_is_regression",
			baseRaw:       "permituserenvironment LC_?",
			headRaw:       "permituserenvironment LC_*",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:        "permit_user_environment_narrowing_pattern_list_is_subset",
			baseRaw:     "permituserenvironment LANG,LC_*",
			headRaw:     "permituserenvironment LANG",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:        "permit_user_environment_wildcard_covers_specific_env_var",
			baseRaw:     "permituserenvironment LANG,LC_*",
			headRaw:     "permituserenvironment LANG,LC_TIME",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:        "permit_user_environment_yes_to_pattern_is_subset",
			baseRaw:     "permituserenvironment yes",
			headRaw:     "permituserenvironment LANG",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:        "permit_user_environment_pattern_to_no_is_subset",
			baseRaw:     "permituserenvironment LANG",
			headRaw:     "permituserenvironment no",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "permit_user_environment_default_no_to_pattern_is_regression",
			baseRaw:       "permitrootlogin no",
			headRaw:       "permitrootlogin no\npermituserenvironment LANG",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "permituserenvironment",
		},
		{
			name:        "permit_user_environment_pattern_to_default_no_is_subset",
			baseRaw:     "permitrootlogin no\npermituserenvironment LANG",
			headRaw:     "permitrootlogin no",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "strict_modes_yes_to_no_is_regression",
			baseRaw:       "strictmodes yes",
			headRaw:       "strictmodes no",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "strictmodes",
		},
		{
			name:        "strict_modes_no_to_yes_is_tightening",
			baseRaw:     "strictmodes no",
			headRaw:     "strictmodes yes",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "warn_weak_crypto_yes_to_no_pq_kex_is_regression",
			baseRaw:       "warnweakcrypto yes",
			headRaw:       "warnweakcrypto no-pq-kex",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "warnweakcrypto",
		},
		{
			name:          "warn_weak_crypto_no_pq_kex_to_no_is_regression",
			baseRaw:       "warnweakcrypto no-pq-kex",
			headRaw:       "warnweakcrypto no",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "warnweakcrypto",
		},
		{
			name:          "login_grace_time_60_to_0_unlimited_is_regression",
			baseRaw:       "logingracetime 60",
			headRaw:       "logingracetime 0",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "logingracetime",
		},
		{
			name:        "login_grace_time_0_unlimited_to_60_is_tightening",
			baseRaw:     "logingracetime 0",
			headRaw:     "logingracetime 60",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "max_auth_tries_3_to_6_is_regression",
			baseRaw:       "maxauthtries 3",
			headRaw:       "maxauthtries 6",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "maxauthtries",
		},
		{
			name:          "max_auth_tries_0_to_6_is_regression",
			baseRaw:       "maxauthtries 0",
			headRaw:       "maxauthtries 6",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "maxauthtries",
		},
		{
			name:        "max_auth_tries_6_to_0_is_tightening",
			baseRaw:     "maxauthtries 6",
			headRaw:     "maxauthtries 0",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name:          "max_sessions_0_to_100_is_regression",
			baseRaw:       "maxsessions 0",
			headRaw:       "maxsessions 100",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "maxsessions",
		},
		{
			name:        "max_sessions_10_to_0_is_tightening",
			baseRaw:     "maxsessions 10",
			headRaw:     "maxsessions 0",
			pol:         hybridPol,
			wantOutcome: model.OutcomeProven,
		},
		{
			name: "pqc_strengthening_authorized_additions_proven_under_hybrid_policy",
			baseRaw: strings.Join([]string{
				"kexalgorithms curve25519-sha256",
				"hostkeyalgorithms ecdsa-sha2-nistp384",
				"pubkeyacceptedalgorithms ecdsa-sha2-nistp384",
				"casignaturealgorithms ecdsa-sha2-nistp384",
				"ciphers aes128-ctr",
				"macs hmac-sha2-256-etm@openssh.com",
			}, "\n"),
			headRaw: strings.Join([]string{
				"kexalgorithms mlkem768x25519-sha256,curve25519-sha256",
				"hostkeyalgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384",
				"pubkeyacceptedalgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384",
				"casignaturealgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384",
				"ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr",
				"macs hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
			}, "\n"),
			pol:            hybridPol,
			wantOutcome:    model.OutcomeProven,
			wantAuthorized: 6,
		},
		{
			name:          "strict_algorithm_subset_rejects_even_pqc_kex_addition",
			baseRaw:       "kexalgorithms curve25519-sha256",
			headRaw:       "kexalgorithms mlkem768x25519-sha256,curve25519-sha256",
			pol:           hybridPol,
			opts:          sshdiff.CompareOptions{StrictAlgorithmSubset: true},
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "kexalgorithms",
		},
		{
			name:          "cnsa_2_0_rejects_level3_mlkem768_addition",
			baseRaw:       "kexalgorithms mlkem1024nistp384-sha384",
			headRaw:       "kexalgorithms mlkem1024nistp384-sha384,mlkem768x25519-sha256",
			pol:           cnsaPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "kexalgorithms",
		},
		{
			name:           "cnsa_2_0_authorizes_level5_mlkem1024_and_mldsa87_additions",
			baseRaw:        "kexalgorithms ecdh-sha2-nistp384\nhostkeyalgorithms ecdsa-sha2-nistp384",
			headRaw:        "kexalgorithms mlkem1024nistp384-sha384\nhostkeyalgorithms ssh-mldsa87-p384",
			pol:            cnsaPol,
			wantOutcome:    model.OutcomeProven,
			wantAuthorized: 2,
		},
		{
			name:          "removing_all_mlkem_kex_is_regression",
			baseRaw:       "kexalgorithms mlkem768x25519-sha256,curve25519-sha256",
			headRaw:       "kexalgorithms curve25519-sha256",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "kexalgorithms",
		},
		{
			name:          "removing_all_pqc_hostkeys_is_regression",
			baseRaw:       "hostkeyalgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384",
			headRaw:       "hostkeyalgorithms ecdsa-sha2-nistp384",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "hostkeyalgorithms",
		},
		{
			name:          "removing_all_pqc_pubkeys_is_regression",
			baseRaw:       "pubkeyacceptedalgorithms ssh-mldsa44-ed25519,ecdsa-sha2-nistp384",
			headRaw:       "pubkeyacceptedalgorithms ecdsa-sha2-nistp384",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "pubkeyacceptedalgorithms",
		},
		{
			name:          "adding_classical_kex_is_regression",
			baseRaw:       "kexalgorithms mlkem768x25519-sha256",
			headRaw:       "kexalgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha256",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "kexalgorithms",
		},
		{
			name:          "adding_weak_cbc_cipher_is_regression",
			baseRaw:       "ciphers aes256-gcm@openssh.com",
			headRaw:       "ciphers aes256-gcm@openssh.com,aes128-cbc",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "ciphers",
		},
		{
			name:          "adding_non_aead_ctr_cipher_is_regression",
			baseRaw:       "ciphers aes256-gcm@openssh.com",
			headRaw:       "ciphers aes256-gcm@openssh.com,aes128-ctr",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "ciphers",
		},
		{
			name:           "cnsa_2_0_authorizes_aes256_gcm_and_sha512_etm",
			baseRaw:        "ciphers aes128-ctr\nmacs hmac-sha2-256-etm@openssh.com",
			headRaw:        "ciphers aes256-gcm@openssh.com,aes128-ctr\nmacs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
			pol:            cnsaPol,
			wantOutcome:    model.OutcomeProven,
			wantAuthorized: 2,
		},
		{
			name:          "cnsa_2_0_rejects_128bit_gcm_cipher_addition",
			baseRaw:       "ciphers aes256-gcm@openssh.com",
			headRaw:       "ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com",
			pol:           cnsaPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "ciphers",
		},
		{
			name:          "cnsa_2_0_rejects_chacha20_cipher_addition",
			baseRaw:       "ciphers aes256-gcm@openssh.com",
			headRaw:       "ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
			pol:           cnsaPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "ciphers",
		},
		{
			name:          "cnsa_2_0_rejects_sha256_etm_mac_addition",
			baseRaw:       "macs hmac-sha2-512-etm@openssh.com",
			headRaw:       "macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
			pol:           cnsaPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "macs",
		},
		{
			name:          "cnsa_2_0_rejects_umac128_etm_mac_addition",
			baseRaw:       "macs hmac-sha2-512-etm@openssh.com",
			headRaw:       "macs hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com",
			pol:           cnsaPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "macs",
		},
		{
			name:          "empty_base_algs_catches_weak_head_cipher_and_hostkey",
			baseRaw:       "permitrootlogin no",
			headRaw:       "permitrootlogin no\nciphers 3des-cbc\nhostkeyalgorithms ssh-dss",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "ciphers",
		},
		{
			name:          "empty_base_algs_strict_subset_rejects_head_addition",
			baseRaw:       "permitrootlogin no",
			headRaw:       "permitrootlogin no\nkexalgorithms mlkem768x25519-sha256",
			pol:           hybridPol,
			opts:          sshdiff.CompareOptions{StrictAlgorithmSubset: true},
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "kexalgorithms",
		},
		{
			name:          "adding_non_etm_mac_is_regression",
			baseRaw:       "macs hmac-sha2-512-etm@openssh.com",
			headRaw:       "macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "macs",
		},
		{
			name:          "deterministic_first_counterexample_sorted_by_directive",
			baseRaw:       "x11forwarding no\nallowagentforwarding no",
			headRaw:       "x11forwarding yes\nallowagentforwarding yes",
			pol:           hybridPol,
			wantOutcome:   model.OutcomeDisproven,
			wantDirective: "allowagentforwarding",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			baseM, err := sshdiff.ParseEffectiveOutput(tc.baseRaw)
			if err != nil {
				t.Fatalf("parse base: %v", err)
			}
			headM, err := sshdiff.ParseEffectiveOutput(tc.headRaw)
			if err != nil {
				t.Fatalf("parse head: %v", err)
			}
			res := sshdiff.CompareEffectiveModels(baseM, headM, tc.pol, tc.opts)
			if res.Outcome != tc.wantOutcome {
				t.Fatalf("Outcome = %q, want %q (summary=%q, regressions=%+v)", res.Outcome, tc.wantOutcome, res.Summary, res.Regressions)
			}
			switch tc.wantOutcome {
			case model.OutcomeProven:
				testutil.CheckRepair(t, res, "")
			case model.OutcomeDisproven:
				testutil.CheckRepair(t, res, "reachable_violation", "proof sshd-diff")
			default:
				testutil.CheckRepair(t, res, "solver_unknown")
			}
			if len(res.AuthorizedAdditions) != tc.wantAuthorized {
				t.Fatalf("len(AuthorizedAdditions) = %d, want %d: %+v", len(res.AuthorizedAdditions), tc.wantAuthorized, res.AuthorizedAdditions)
			}
			if tc.wantOutcome == model.OutcomeDisproven {
				if res.ReasonCode != model.ReasonCounterexampleFound || res.Counterexample == nil {
					t.Fatalf("expected counterexample_found and non-nil counterexample, got %+v", res)
				}
				if err := res.Counterexample.ValidateInvariants(); err != nil {
					t.Fatalf("counterexample invariant error: %v", err)
				}
				if !res.Counterexample.ReproducibleInEvaluator {
					t.Fatalf("expected ReproducibleInEvaluator=true")
				}
				if gotDir, _ := res.Counterexample.Input["directive"].(string); gotDir != tc.wantDirective {
					t.Fatalf("counterexample directive = %q, want %q", gotDir, tc.wantDirective)
				}
			} else if res.Counterexample != nil || res.ReasonCode != model.ReasonNone {
				t.Fatalf("expected nil counterexample and empty reason on proven, got %+v", res)
			}
		})
	}

	t.Run("direct_struct_unrecognized_value_fails_closed_as_unknown", func(t *testing.T) {
		t.Parallel()
		res := sshdiff.CompareEffectiveModels(
			sshdiff.EffectiveModel{PermitRootLogin: "no"},
			sshdiff.EffectiveModel{PermitRootLogin: "unrecognized-mode"},
			hybridPol,
			sshdiff.CompareOptions{},
		)
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected OutcomeUnknown + ReasonUnsupportedSemantics on unvalidated struct literal, got %+v", res)
		}

		resEnv := sshdiff.CompareEffectiveModels(
			sshdiff.EffectiveModel{PermitUserEnvironment: "LANG"},
			sshdiff.EffectiveModel{PermitUserEnvironment: "!LD_*"},
			hybridPol,
			sshdiff.CompareOptions{},
		)
		if resEnv.Outcome != model.OutcomeUnknown || resEnv.ReasonCode != model.ReasonUnsupportedSemantics {
			t.Fatalf("expected OutcomeUnknown + ReasonUnsupportedSemantics on negated PermitUserEnvironment, got %+v", resEnv)
		}
	})

	t.Run("unmodeled_directive_changes_return_unknown_and_unchanged_remains_proven", func(t *testing.T) {
		t.Parallel()

		unmodeledCases := []struct {
			name            string
			baseRaw         string
			headRaw         string
			wantOutcome     model.CheckOutcome
			wantReason      model.ReasonCode
			wantUnsupported []string
		}{
			{
				name:            "removing_allowusers_is_unknown",
				baseRaw:         "permitrootlogin no\nallowusers alice\nallowusers bob\n",
				headRaw:         "permitrootlogin no\n",
				wantOutcome:     model.OutcomeUnknown,
				wantReason:      model.ReasonIncompleteInputs,
				wantUnsupported: []string{"unmodeled_directive_changed:allowusers"},
			},
			{
				name:            "enabling_hostbased_authentication_is_unknown",
				baseRaw:         "permitrootlogin no\nhostbasedauthentication no\n",
				headRaw:         "permitrootlogin no\nhostbasedauthentication yes\n",
				wantOutcome:     model.OutcomeUnknown,
				wantReason:      model.ReasonIncompleteInputs,
				wantUnsupported: []string{"unmodeled_directive_changed:hostbasedauthentication"},
			},
			{
				name:            "changing_authorized_keys_file_is_unknown",
				baseRaw:         "permitrootlogin no\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n",
				headRaw:         "permitrootlogin no\nauthorizedkeysfile /etc/ssh/custom_keys\n",
				wantOutcome:     model.OutcomeUnknown,
				wantReason:      model.ReasonIncompleteInputs,
				wantUnsupported: []string{"unmodeled_directive_changed:authorizedkeysfile"},
			},
			{
				name:            "changing_authentication_methods_is_unknown",
				baseRaw:         "permitrootlogin no\nauthenticationmethods publickey,keyboard-interactive\n",
				headRaw:         "permitrootlogin no\nauthenticationmethods any\n",
				wantOutcome:     model.OutcomeUnknown,
				wantReason:      model.ReasonIncompleteInputs,
				wantUnsupported: []string{"unmodeled_directive_changed:authenticationmethods"},
			},
			{
				name:            "enabling_permit_tunnel_is_unknown",
				baseRaw:         "permitrootlogin no\npermittunnel no\n",
				headRaw:         "permitrootlogin no\npermittunnel yes\n",
				wantOutcome:     model.OutcomeUnknown,
				wantReason:      model.ReasonIncompleteInputs,
				wantUnsupported: []string{"unmodeled_directive_changed:permittunnel"},
			},
			{
				name:        "unchanged_unmodeled_directives_remain_proven",
				baseRaw:     "permitrootlogin no\nallowusers alice\nhostbasedauthentication no\nauthorizedkeysfile .ssh/authorized_keys\nauthenticationmethods publickey\npermittunnel no\n",
				headRaw:     "permitrootlogin no\nallowusers alice\nhostbasedauthentication no\nauthorizedkeysfile .ssh/authorized_keys\nauthenticationmethods publickey\npermittunnel no\n",
				wantOutcome: model.OutcomeProven,
				wantReason:  model.ReasonNone,
			},
			{
				name:            "modeled_regression_beats_unmodeled_change",
				baseRaw:         "permitrootlogin no\nallowusers alice\n",
				headRaw:         "permitrootlogin yes\n",
				wantOutcome:     model.OutcomeDisproven,
				wantReason:      model.ReasonCounterexampleFound,
				wantUnsupported: []string{"unmodeled_directive_changed:allowusers"},
			},
		}

		for _, tc := range unmodeledCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				baseM, parseErr := sshdiff.ParseEffectiveOutput(tc.baseRaw)
				if parseErr != nil {
					t.Fatalf("parse base: %v", parseErr)
				}
				headM, parseErr := sshdiff.ParseEffectiveOutput(tc.headRaw)
				if parseErr != nil {
					t.Fatalf("parse head: %v", parseErr)
				}
				res := sshdiff.CompareEffectiveModels(baseM, headM, hybridPol, sshdiff.CompareOptions{})
				if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
					t.Fatalf("got (%q, %q, unsupported=%v), want (%q, %q, unsupported=%v)",
						res.Outcome, res.ReasonCode, res.Unsupported, tc.wantOutcome, tc.wantReason, tc.wantUnsupported)
				}
				if !slices.Equal(res.Unsupported, tc.wantUnsupported) {
					t.Fatalf("Unsupported = %v, want %v", res.Unsupported, tc.wantUnsupported)
				}
			})
		}
	})
}

func initTestGitRepo(t *testing.T) string {
	t.Helper()
	ctx := t.Context()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.name", "Latis Test"},
		{"config", "user.email", "latis@example.invalid"},
	} {
		if out, err := gitutil.Command(ctx, dir, args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	return dir
}

func commitGitFiles(t *testing.T, repoDir, message string, files map[string]string) string {
	t.Helper()
	ctx := t.Context()
	for rel, body := range files {
		full := filepath.Join(repoDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	if out, err := gitutil.Command(ctx, repoDir, "add", "-A").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v (%s)", err, string(out))
	}
	if out, err := gitutil.Command(ctx, repoDir, "commit", "-q", "-m", message).CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v (%s)", err, string(out))
	}
	out, err := gitutil.Command(ctx, repoDir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func TestEvaluateGitRangeWithInjectableCheckerUnavailable(t *testing.T) {
	t.Parallel()

	repo := initTestGitRepo(t)
	baseSHA := commitGitFiles(t, repo, "base", map[string]string{
		"etc/ssh/sshd_config": "PermitRootLogin no\nKexAlgorithms curve25519-sha256\n",
	})
	headSHA := commitGitFiles(t, repo, "head", map[string]string{
		"etc/ssh/sshd_config": "PermitRootLogin no\nKexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
	})

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}
	res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
		RepoRoot:              repo,
		RelPath:               "etc/ssh/sshd_config",
		BaseSHA:               baseSHA,
		HeadSHA:               headSHA,
		Policy:                pol,
		MatchContext:          "user=alice;$(id)",
		StrictAlgorithmSubset: true,
		Render: func(context.Context, string, string) (string, string, error) {
			return "", "", fmt.Errorf("lookup sshd: %w", verify.ErrSSHDUnavailable)
		},
	})

	testutil.CheckRepair(t, res, "solver_unknown", "--config etc/ssh/sshd_config", baseSHA, headSHA, "--strict-alg-subset", "--match-context 'user=alice;$(id)'")
	if res.Schema != sshdiff.SchemaVersion {
		t.Fatalf("Schema = %q, want %q", res.Schema, sshdiff.SchemaVersion)
	}
	if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonCheckerUnavailable {
		t.Fatalf("expected OutcomeUnknown + ReasonCheckerUnavailable, got outcome=%q reason=%q", res.Outcome, res.ReasonCode)
	}
	if res.Obligation.Coverage.CompleteForScope {
		t.Fatalf("expected CompleteForScope=false when sshd is unavailable")
	}
	if res.Obligation.Method != model.MethodWorkingDirCommand || res.Obligation.ProvenanceClass != model.ProvenanceIndependentlyVerified {
		t.Fatalf("unexpected obligation metadata: %+v", res.Obligation)
	}
}

func TestEvaluateGitRangeRealSSHDIntegration(t *testing.T) {
	probeDir := t.TempDir()
	probeCfg := filepath.Join(probeDir, "sshd_config")
	if err := os.WriteFile(probeCfg, []byte("PermitRootLogin no\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verify.RenderSSHDConfig(t.Context(), probeCfg, ""); errors.Is(err, verify.ErrSSHDUnavailable) {
		t.Skipf("sshd unavailable on host: %v", err)
	}

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatal(err)
	}
	repo := initTestGitRepo(t)

	baseSHA := commitGitFiles(t, repo, "base classical sshd", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	pqcHeadSHA := commitGitFiles(t, repo, "head pqc upgrade with unconditional Match all", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 30",
			"Match all",
			"  X11Forwarding no",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
	})

	t.Run("clean_pqc_upgrade_is_proven_and_replay_deterministic", func(t *testing.T) {
		res1 := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  pqcHeadSHA,
			Policy:   pol,
		})
		if res1.Outcome != model.OutcomeProven || res1.ReasonCode != model.ReasonNone {
			t.Fatalf("expected OutcomeProven, got outcome=%q reason=%q err=%q unsupported=%v", res1.Outcome, res1.ReasonCode, res1.Error, res1.Unsupported)
		}
		if !res1.Obligation.Coverage.CompleteForScope || len(res1.Obligation.Coverage.Unsupported) != 0 {
			t.Fatalf("expected CompleteForScope=true and zero unsupported items, got %+v", res1.Obligation.Coverage)
		}
		if res1.RenderBaseMS <= 0 || res1.RenderHeadMS <= 0 || res1.ElapsedMS <= 0 {
			t.Fatalf("expected positive timings, got base=%.3fms head=%.3fms compare=%.3fms total=%.3fms",
				res1.RenderBaseMS, res1.RenderHeadMS, res1.CompareMS, res1.ElapsedMS)
		}
		if len(res1.AuthorizedAdditions) != 1 || res1.AuthorizedAdditions[0].Directive != "kexalgorithms" {
			t.Fatalf("expected authorized kexalgorithms addition, got %+v", res1.AuthorizedAdditions)
		}
		if len(res1.Obligation.Assumptions) != 2 ||
			!strings.HasPrefix(res1.Obligation.Assumptions[0], "sshd_match_context:") ||
			!strings.HasPrefix(res1.Obligation.Assumptions[1], "sshd_version:OpenSSH_") {
			t.Fatalf("unexpected obligation assumptions: %v", res1.Obligation.Assumptions)
		}

		res2 := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  pqcHeadSHA,
			Policy:   pol,
		})
		if res1.Obligation.ObligationDigest != res2.Obligation.ObligationDigest ||
			res1.Obligation.Evidence.Digest != res2.Obligation.Evidence.Digest {
			t.Fatalf("expected deterministic obligation digests across runs despite ephemeral host keys: run1=%+v run2=%+v",
				res1.Obligation, res2.Obligation)
		}

		// Verify the emitted ObligationEntry seals and passes receipt acceptance cleanly.
		now := time.Now().UTC().Format(time.RFC3339Nano)
		rcpt := &receipt.Receipt{
			Schema:              receipt.SchemaVersion,
			ProvenanceClass:     model.ProvenanceIndependentlyVerified,
			EvaluationTimestamp: now,
			Policy:              res1.Policy,
			PolicyDigest:        res1.PolicyDigest,
			Pack:                pol.EffectivePack(),
			BaseSHA:             res1.BaseSHA,
			HeadCommitSHA:       res1.HeadSHA,
			HeadTreeSHA:         res1.HeadSHA,
			ExecutionContext: receipt.ExecutionContext{
				Mode:                   "environmental_workdir",
				SemanticsVersion:       receipt.SemanticsVersion,
				HasEnvironmentalChecks: true,
			},
			Checks:      []receipt.CheckEntry{},
			Obligations: []receipt.ObligationEntry{res1.Obligation},
			Verdict:     model.VerifyVerdictPassed,
		}
		for _, coreName := range receipt.DefaultCoreChecks() {
			rcpt.Checks = append(rcpt.Checks, receipt.CheckEntry{
				Name:           coreName,
				Passed:         true,
				Outcome:        model.OutcomePassed,
				EvidenceMethod: model.MethodDeterministicGitTree,
			})
		}
		if err := receipt.NormalizeAndSeal(rcpt); err != nil {
			t.Fatalf("receipt.NormalizeAndSeal failed on sshdiff obligation: %v", err)
		}
		manifest := &receipt.RequiredManifest{
			Schema:              receipt.ManifestSchemaVersion,
			RequiredObligations: []string{sshdiff.DefaultObligationID},
		}
		scopeStatus, reasons := receipt.EvaluateScopeCompleteness(rcpt, manifest)
		if scopeStatus != receipt.ScopeComplete {
			t.Fatalf("expected ScopeComplete for proven sshdiff obligation, got %s (%v)", scopeStatus, reasons)
		}

		txt := sshdiff.RenderText(res1)
		t.Logf("measured sshd -T timings: render_base_ms=%.2f render_head_ms=%.2f compare_ms=%.3f total=%.2f",
			res1.RenderBaseMS, res1.RenderHeadMS, res1.CompareMS, res1.ElapsedMS)
		for _, wantSub := range []string{
			"SSHD semantic diff: PROVEN (0 regressions)",
			"render_base_ms=",
			"render_head_ms=",
			"compare_ms=",
			"Coverage: complete",
			"Authorized additions:",
		} {
			if !strings.Contains(txt, wantSub) {
				t.Fatalf("RenderText missing %q:\n%s", wantSub, txt)
			}
		}
		if strings.Contains(txt, "\x1b") {
			t.Fatalf("RenderText must not contain ANSI escape sequences:\n%s", txt)
		}
		for _, line := range strings.Split(strings.TrimSuffix(txt, "\n"), "\n") {
			if len(line) > 80 {
				t.Fatalf("RenderText line exceeds 80 columns (%d chars): %q", len(line), line)
			}
		}
	})

	regHeadSHA := commitGitFiles(t, repo, "head root login regression", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"Include sshd_config.d/*.conf",
			"PermitRootLogin yes",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
	})

	t.Run("permit_root_login_regression_is_disproven_with_counterexample", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  regHeadSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected OutcomeDisproven + ReasonCounterexampleFound, got %+v", res)
		}
		if res.Counterexample == nil || res.Counterexample.BaseResult != "no" || res.Counterexample.HeadResult != "yes" {
			t.Fatalf("unexpected counterexample: %+v", res.Counterexample)
		}
		if res.Obligation.CounterexampleDigest == "" {
			t.Fatalf("expected non-empty CounterexampleDigest on disproven obligation")
		}
		txt := sshdiff.RenderText(res)
		if !strings.Contains(txt, "SSHD semantic diff: DISPROVEN (1 regression)") || !strings.Contains(txt, "Counterexample:") {
			t.Fatalf("unexpected RenderText for disproven result:\n%s", txt)
		}
	})

	matchUnknownSHA := commitGitFiles(t, repo, "head conditional Match User bob without global regression", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			"Match User bob",
			"  X11Forwarding yes",
		}, "\n") + "\n",
	})

	t.Run("conditional_match_block_prevents_false_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  matchUnknownSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for conditional Match, got outcome=%q reason=%q", res.Outcome, res.ReasonCode)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=false when conditional Match exists")
		}
		if !slices.Contains(res.Obligation.Coverage.Unsupported, "conditional_match:User bob") {
			t.Fatalf("expected conditional_match:User bob in Unsupported, got %v", res.Obligation.Coverage.Unsupported)
		}
	})

	disprovenBeatsUnknownSHA := commitGitFiles(t, repo, "head regression plus conditional Match User bob", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"Include sshd_config.d/*.conf",
			"PermitRootLogin yes",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			"Match User bob",
			"  X11Forwarding yes",
		}, "\n") + "\n",
	})

	t.Run("disproven_beats_unknown_when_regression_and_conditional_match_coexist", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  disprovenBeatsUnknownSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound || res.Counterexample == nil {
			t.Fatalf("expected OutcomeDisproven to beat OutcomeUnknown, got outcome=%q reason=%q ce=%+v", res.Outcome, res.ReasonCode, res.Counterexample)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "conditional_match:User bob") {
			t.Fatalf("expected incomplete scope coverage recording conditional_match:User bob alongside disproof, got %+v", res.Obligation.Coverage)
		}
	})

	extIncludeSHA := commitGitFiles(t, repo, "head external host Include outside git tree", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"Include /etc/ssh/host_external_dropin.conf",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
	})

	t.Run("external_host_include_outside_git_tree_returns_unknown", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  extIncludeSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for external Include, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=false for external Include")
		}
		if !slices.Contains(res.Obligation.Coverage.Unsupported, "external_include:/etc/ssh/host_external_dropin.conf") {
			t.Fatalf("expected external_include:/etc/ssh/host_external_dropin.conf in Unsupported, got %v", res.Obligation.Coverage.Unsupported)
		}
	})

	quotedMatchSHA := commitGitFiles(t, repo, "head double-quoted Match User root", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			`"Match" User root`,
			"  PermitRootLogin yes",
		}, "\n") + "\n",
	})

	t.Run("double_quoted_match_keyword_prevents_false_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  quotedMatchSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for quoted Match, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=false when quoted Match exists")
		}
		if !slices.Contains(res.Obligation.Coverage.Unsupported, "conditional_match:User root") {
			t.Fatalf("expected conditional_match:User root in Unsupported, got %v", res.Obligation.Coverage.Unsupported)
		}
	})

	outsideHostFile := filepath.Join(t.TempDir(), "host_ext.conf")
	if err := os.WriteFile(outsideHostFile, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	quotedIncludeSHA := commitGitFiles(t, repo, "head double-quoted Include external host file", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			`"Include" ` + outsideHostFile,
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
	})

	t.Run("double_quoted_include_keyword_confines_external_host_file", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  quotedIncludeSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for quoted external Include, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=false for quoted external Include")
		}
		if !slices.Contains(res.Obligation.Coverage.Unsupported, "external_include:"+outsideHostFile) {
			t.Fatalf("expected external_include:%s in Unsupported, got %v", outsideHostFile, res.Obligation.Coverage.Unsupported)
		}
		if res.HeadModel != nil && res.HeadModel.PermitRootLogin == "yes" {
			t.Fatalf("sshd -T read unconfined external host file via quoted Include!")
		}
	})

	brokenHeadSHA := commitGitFiles(t, repo, "head broken sshd directive", map[string]string{
		"etc/ssh/sshd_config": "NotAValidOpenSSHServerOption bogus\n",
	})

	t.Run("broken_head_config_fails_closed", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  brokenHeadSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeFailed + ReasonIncompleteInputs for broken head config, got outcome=%q reason=%q", res.Outcome, res.ReasonCode)
		}
		if res.Error == "" {
			t.Fatalf("expected diagnostic error message on broken head config")
		}
	})

	brokenNestedInTreeSHA := commitGitFiles(t, repo, "head in-tree /etc/ssh include with missing nested relative include", map[string]string{
		"etc/ssh/sshd_config":                         "Include /etc/ssh/sshd_config.d/20-broken-nested.conf\nPermitRootLogin no\n",
		"etc/ssh/sshd_config.d/20-broken-nested.conf": "Include missing_relative_child.conf\n",
	})

	t.Run("in_tree_etc_ssh_include_with_broken_nested_relative_include_fails_closed", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  brokenNestedInTreeSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeFailed + ReasonIncompleteInputs for broken nested relative include, got outcome=%q reason=%q", res.Outcome, res.ReasonCode)
		}
	})

	t.Run("broken_base_with_valid_head_returns_unknown", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  brokenHeadSHA,
			HeadSHA:  pqcHeadSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs when base fails to render, got outcome=%q reason=%q", res.Outcome, res.ReasonCode)
		}
	})

	if err := os.Remove(filepath.Join(repo, "etc", "ssh", "sshd_config.d", "20-broken-nested.conf")); err != nil {
		t.Fatalf("remove broken nested fixture: %v", err)
	}

	midQuotedMatchUserSHA := commitGitFiles(t, repo, "head mid-quoted Match User root", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			`M"atch" User root`,
			"  PermitRootLogin yes",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("mid_quoted_match_user_root_prevents_false_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  midQuotedMatchUserSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for M\"atch\" User root, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "conditional_match:User root") {
			t.Fatalf("expected conditional_match:User root in Unsupported, got %+v", res.Obligation.Coverage)
		}
	})

	midQuotedMatchAllSHA := commitGitFiles(t, repo, "head mid-quoted Match all", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			`M"atch" all`,
			"  X11Forwarding no",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("mid_quoted_match_all_is_unconditional_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  midQuotedMatchAllSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("expected OutcomeProven for M\"atch\" all, got outcome=%q reason=%q unsupported=%v err=%q", res.Outcome, res.ReasonCode, res.Unsupported, res.Error)
		}
		if !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=true for unconditional M\"atch\" all")
		}
	})

	midQuotedIncludeSpaceSHA := commitGitFiles(t, repo, "head mid-quoted Include external host file with space", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			`I"nclude" ` + outsideHostFile,
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("mid_quoted_include_with_space_confines_external_file", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  midQuotedIncludeSpaceSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for I\"nclude\" <path>, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "external_include:"+outsideHostFile) {
			t.Fatalf("expected external_include:%s in Unsupported, got %+v", outsideHostFile, res.Obligation.Coverage)
		}
		if res.HeadModel != nil && res.HeadModel.PermitRootLogin == "yes" {
			t.Fatalf("sshd -T read unconfined external host file via I\"nclude\" <path>!")
		}
	})

	midQuotedIncludeAdjacentSHA := commitGitFiles(t, repo, "head mid-quoted Include adjacent external host file", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			`I"nclude"` + outsideHostFile,
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("mid_quoted_include_adjacent_path_confines_external_file", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  midQuotedIncludeAdjacentSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for I\"nclude\"<path>, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "external_include:"+outsideHostFile) {
			t.Fatalf("expected external_include:%s in Unsupported, got %+v", outsideHostFile, res.Obligation.Coverage)
		}
		if res.HeadModel != nil && res.HeadModel.PermitRootLogin == "yes" {
			t.Fatalf("sshd -T read unconfined external host file via I\"nclude\"<path>!")
		}
	})

	midQuotedShadowSHA := commitGitFiles(t, repo, "head mid-quoted Include /etc/shadow", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			`I"nclude"/etc/shadow`,
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("mid_quoted_include_etc_shadow_never_reaches_sshd", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  midQuotedShadowSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for I\"nclude\"/etc/shadow, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if !slices.Contains(res.Unsupported, "external_include:/etc/shadow") {
			t.Fatalf("expected external_include:/etc/shadow in Unsupported, got %v", res.Unsupported)
		}
	})

	zzzAtchSHA := commitGitFiles(t, repo, "head invalid Zzz\"atch\" directive", map[string]string{
		"etc/ssh/sshd_config": "Zzz\"atch\" User root\nPermitRootLogin no\n",
	})

	t.Run("non_match_mid_quoted_zzzatch_fails_validation_not_classified_as_match", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  zzzAtchSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeFailed for Zzz\"atch\", got outcome=%q reason=%q unsupported=%v", res.Outcome, res.ReasonCode, res.Unsupported)
		}
		for _, u := range res.Unsupported {
			if strings.HasPrefix(u, "conditional_match:") || strings.HasPrefix(u, "external_include:") {
				t.Fatalf("Zzz\"atch\" must not be misclassified as Match/Include: %v", res.Unsupported)
			}
		}
	})

	unmodeledBaseSHA := commitGitFiles(t, repo, "base with unmodeled security directives", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			"AllowUsers alice",
			"HostbasedAuthentication no",
			"AuthorizedKeysFile .ssh/authorized_keys",
			"AuthenticationMethods publickey",
			"PermitTunnel no",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	unmodeledUnchangedPQC := commitGitFiles(t, repo, "head keeps unmodeled directives unchanged while upgrading kex", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 30",
			"AllowUsers alice",
			"HostbasedAuthentication no",
			"AuthorizedKeysFile .ssh/authorized_keys",
			"AuthenticationMethods publickey",
			"PermitTunnel no",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
	})

	t.Run("unchanged_unmodeled_directives_in_real_sshd_remain_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  unmodeledBaseSHA,
			HeadSHA:  unmodeledUnchangedPQC,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("expected OutcomeProven when unmodeled directives are unchanged, got outcome=%q reason=%q unsupported=%v err=%q", res.Outcome, res.ReasonCode, res.Unsupported, res.Error)
		}
		if !res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("expected CompleteForScope=true when unmodeled directives are unchanged")
		}
	})

	realUnmodeledChanges := []struct {
		name      string
		directive string
		cfg       string
	}{
		{
			name:      "remove_allowusers",
			directive: "allowusers",
			cfg: strings.Join([]string{
				"HostKey /nonexistent/host_ed25519_key",
				"Include sshd_config.d/*.conf",
				"PermitRootLogin no",
				"PasswordAuthentication no",
				"LoginGraceTime 60",
				"HostbasedAuthentication no",
				"AuthorizedKeysFile .ssh/authorized_keys",
				"AuthenticationMethods publickey",
				"PermitTunnel no",
			}, "\n") + "\n",
		},
		{
			name:      "enable_hostbased_authentication",
			directive: "hostbasedauthentication",
			cfg: strings.Join([]string{
				"HostKey /nonexistent/host_ed25519_key",
				"Include sshd_config.d/*.conf",
				"PermitRootLogin no",
				"PasswordAuthentication no",
				"LoginGraceTime 60",
				"AllowUsers alice",
				"HostbasedAuthentication yes",
				"AuthorizedKeysFile .ssh/authorized_keys",
				"AuthenticationMethods publickey",
				"PermitTunnel no",
			}, "\n") + "\n",
		},
		{
			name:      "change_authorized_keys_file",
			directive: "authorizedkeysfile",
			cfg: strings.Join([]string{
				"HostKey /nonexistent/host_ed25519_key",
				"Include sshd_config.d/*.conf",
				"PermitRootLogin no",
				"PasswordAuthentication no",
				"LoginGraceTime 60",
				"AllowUsers alice",
				"HostbasedAuthentication no",
				"AuthorizedKeysFile /etc/ssh/other_keys",
				"AuthenticationMethods publickey",
				"PermitTunnel no",
			}, "\n") + "\n",
		},
		{
			name:      "change_authentication_methods",
			directive: "authenticationmethods",
			cfg: strings.Join([]string{
				"HostKey /nonexistent/host_ed25519_key",
				"Include sshd_config.d/*.conf",
				"PermitRootLogin no",
				"PasswordAuthentication no",
				"LoginGraceTime 60",
				"AllowUsers alice",
				"HostbasedAuthentication no",
				"AuthorizedKeysFile .ssh/authorized_keys",
				"AuthenticationMethods any",
				"PermitTunnel no",
			}, "\n") + "\n",
		},
		{
			name:      "enable_permit_tunnel",
			directive: "permittunnel",
			cfg: strings.Join([]string{
				"HostKey /nonexistent/host_ed25519_key",
				"Include sshd_config.d/*.conf",
				"PermitRootLogin no",
				"PasswordAuthentication no",
				"LoginGraceTime 60",
				"AllowUsers alice",
				"HostbasedAuthentication no",
				"AuthorizedKeysFile .ssh/authorized_keys",
				"AuthenticationMethods publickey",
				"PermitTunnel yes",
			}, "\n") + "\n",
		},
	}

	for _, tc := range realUnmodeledChanges {
		sha := commitGitFiles(t, repo, "unmodeled change "+tc.name, map[string]string{
			"etc/ssh/sshd_config":                  tc.cfg,
			"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
		})
		t.Run("real_sshd_unmodeled_"+tc.name+"_returns_unknown", func(t *testing.T) {
			res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
				RepoRoot: repo,
				RelPath:  "etc/ssh/sshd_config",
				BaseSHA:  unmodeledBaseSHA,
				HeadSHA:  sha,
				Policy:   pol,
			})
			if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
				t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for %s, got outcome=%q reason=%q unsupported=%v", tc.name, res.Outcome, res.ReasonCode, res.Unsupported)
			}
			wantTag := "unmodeled_directive_changed:" + tc.directive
			if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, wantTag) {
				t.Fatalf("expected CompleteForScope=false and %q in Unsupported, got %+v", wantTag, res.Obligation.Coverage)
			}
		})
	}

	leadingEqualsMatchSHA := commitGitFiles(t, repo, "head leading-equals Match User alice", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			"=Match User alice",
			"  PermitRootLogin yes",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("leading_equals_match_user_alice_prevents_false_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  leadingEqualsMatchSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for =Match User alice, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "conditional_match:User alice") {
			t.Fatalf("expected conditional_match:User alice in Unsupported, got %+v", res.Obligation.Coverage)
		}
	})

	spacedLeadingEqualsMatchSHA := commitGitFiles(t, repo, "head spaced leading-equals Match User alice", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
			" = Match User alice",
			"  PermitRootLogin yes",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("spaced_leading_equals_match_user_alice_prevents_false_proven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  spacedLeadingEqualsMatchSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for ' = Match User alice', got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "conditional_match:User alice") {
			t.Fatalf("expected conditional_match:User alice in Unsupported, got %+v", res.Obligation.Coverage)
		}
	})

	leadingEqualsIncludeSHA := commitGitFiles(t, repo, "head leading-equals Include /etc/hostname", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"=Include /etc/hostname",
			"Include sshd_config.d/*.conf",
			"PermitRootLogin no",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("leading_equals_include_etc_hostname_confines_external_file", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  leadingEqualsIncludeSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("expected OutcomeUnknown + ReasonIncompleteInputs for =Include /etc/hostname, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Obligation.Coverage.CompleteForScope || !slices.Contains(res.Unsupported, "external_include:/etc/hostname") {
			t.Fatalf("expected external_include:/etc/hostname in Unsupported, got %+v", res.Obligation.Coverage)
		}
	})

	leadingEqualsPermitRootSHA := commitGitFiles(t, repo, "head leading-equals PermitRootLogin yes", map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"HostKey /nonexistent/host_ed25519_key",
			"Include sshd_config.d/*.conf",
			"=PermitRootLogin yes",
			"PasswordAuthentication no",
			"LoginGraceTime 60",
		}, "\n") + "\n",
		"etc/ssh/sshd_config.d/10-crypto.conf": "KexAlgorithms curve25519-sha256\n",
	})

	t.Run("leading_equals_permit_root_login_yes_is_disproven", func(t *testing.T) {
		res := sshdiff.EvaluateGitRange(t.Context(), sshdiff.RangeOptions{
			RepoRoot: repo,
			RelPath:  "etc/ssh/sshd_config",
			BaseSHA:  baseSHA,
			HeadSHA:  leadingEqualsPermitRootSHA,
			Policy:   pol,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonCounterexampleFound {
			t.Fatalf("expected OutcomeDisproven + ReasonCounterexampleFound for =PermitRootLogin yes, got outcome=%q reason=%q err=%q", res.Outcome, res.ReasonCode, res.Error)
		}
		if res.Counterexample == nil || res.Counterexample.BaseResult != "no" || res.Counterexample.HeadResult != "yes" {
			t.Fatalf("unexpected counterexample for =PermitRootLogin yes: %+v", res.Counterexample)
		}
	})
}

func TestRenderTextEscapesANSIAndNewlines(t *testing.T) {
	t.Parallel()
	res := sshdiff.Result{
		Outcome:      model.OutcomeDisproven,
		ReasonCode:   model.ReasonCounterexampleFound,
		File:         "etc/ssh/\x1b[2Jsshd_config\nspoof",
		BaseSHA:      "1111\x1b[31m",
		HeadSHA:      "2222\x1b[31m",
		Policy:       "nsa-hybrid\x1b[31m",
		MatchContext: "user=bob\x1b[31m\nspoof",
		SSHDVersion:  "OpenSSH_9.9\x1b[31m\nspoof",
		Unsupported:  []string{"external_include:/etc/\x1b[31mhost\nline"},
		Summary:      "reg\x1b[2J\x1b[H\nSSHD semantic diff: PROVEN (0 regressions)",
		Error:        "err\x1b[31m\nspoof",
		Counterexample: &model.Counterexample{
			Summary:    "ce\x1b[31m\nspoof",
			BaseResult: "no\x1b[31m",
			HeadResult: "yes\x1b[32m\nspoof",
		},
		Regressions: []sshdiff.Regression{{
			Directive: "permitrootlogin\x1b[31m",
			Kind:      "weakened\x1b[31m",
			Summary:   "root enabled\x1b[31m\nspoof",
		}},
		AuthorizedAdditions: []sshdiff.AuthorizedAddition{{
			Directive:  "kexalgorithms\x1b[31m",
			Algorithms: []string{"mlkem768\x1b[32m\nspoof"},
		}},
		Obligation: receipt.ObligationEntry{
			ID: "ssh.sshd_config.\x1b[31mnon_regression",
		},
	}

	out := sshdiff.RenderText(res)
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("sshdiff.RenderText emitted raw ESC byte:\n%s", out)
	}
	if strings.Contains(out, "\nSSHD semantic diff: PROVEN (0 regressions)") {
		t.Fatalf("sshdiff.RenderText allowed injected newline spoofing header:\n%s", out)
	}
	for _, want := range []string{
		`File: etc/ssh/\x1b[2Jsshd_config\nspoof`,
		`Match context: user=bob\x1b[31m\nspoof`,
		`external_include:/etc/\x1b[31mhost\nline`,
		`Summary: reg\x1b[2J\x1b[H\nSSHD semantic diff: PROVEN (0 regressions)`,
		`Error: err\x1b[31m\nspoof`,
		`root enabled\x1b[31m\nspoof`,
		`mlkem768\x1b[32m\nspoof`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("sshdiff.RenderText missing escaped sequence %q:\n%s", want, out)
		}
	}
}
