package smtcert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/model"
)

const cmdWaitDelay = 5 * time.Second

func checkerNameForFormat(f Format) string {
	switch f {
	case FormatAlethe:
		return "carcara"
	case FormatCPC:
		return "ethos"
	default:
		return ""
	}
}

func runIndependentChecker(
	ctx context.Context,
	format Format,
	problemBytes, proofBytes []byte,
	opts VerifyOptions,
) (outcome model.CheckOutcome, reason model.ReasonCode, summary, version, checkerOut string, unsupported []string) {
	checkerName := checkerNameForFormat(format)
	if checkerName == "" {
		return model.OutcomeError, model.ReasonIncompleteInputs, fmt.Sprintf("no checker registered for SMT proof format %q", format), "", "", nil
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	exePath, lookErr := lookPath(checkerName)
	if lookErr != nil || strings.TrimSpace(exePath) == "" {
		return model.OutcomeUnknown, model.ReasonCheckerUnavailable,
			fmt.Sprintf("%s executable not found in PATH", checkerName),
			"", "", []string{checkerName + "_unavailable"}
	}

	tmpDir, mkErr := os.MkdirTemp("", "latis-smtcert-*")
	if mkErr != nil {
		return model.OutcomeError, model.ReasonIncompleteInputs,
			fmt.Sprintf("create temp snapshot directory for %s: %v", checkerName, mkErr),
			"", "", nil
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	problemFile := filepath.Join(tmpDir, "problem.smt2")
	proofExt := ".alethe"
	if format == FormatCPC {
		proofExt = ".cpc"
	}
	proofFile := filepath.Join(tmpDir, "proof"+proofExt)
	if err := os.WriteFile(problemFile, problemBytes, 0o600); err != nil {
		return model.OutcomeError, model.ReasonIncompleteInputs,
			fmt.Sprintf("write temp SMT-LIB2 snapshot: %v", err),
			"", "", nil
	}
	if err := os.WriteFile(proofFile, proofBytes, 0o600); err != nil {
		return model.OutcomeError, model.ReasonIncompleteInputs,
			fmt.Sprintf("write temp SMT proof snapshot: %v", err),
			"", "", nil
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var args []string
	switch format {
	case FormatAlethe:
		// Never pass --ignore-unknown-rules; every step must be checked by Carcara.
		args = []string{"check", proofFile, problemFile}
	case FormatCPC:
		// Always bind CPC verification to the validated SMT-LIB2 problem snapshot.
		args = []string{"--reference=" + problemFile, "--require-proof-of-false", proofFile}
	case FormatAuto:
		return model.OutcomeUnknown, model.ReasonUnsupportedSemantics,
			fmt.Sprintf("unresolved SMT proof format %q for %s", format, checkerName),
			"", "", []string{"unresolved_proof_format"}
	}

	execFn := opts.ExecCmd
	if execFn == nil {
		execFn = defaultExecCmd
	}

	stdout, stderr, runErr := execFn(runCtx, exePath, args...)
	combined := combineCheckerOutput(stdout, stderr)

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return model.OutcomeUnknown, model.ReasonSolverBudgetExhausted,
			fmt.Sprintf("%s timed out after %s", checkerName, timeout),
			"", combined, []string{checkerName + "_timeout"}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return model.OutcomeError, model.ReasonIncompleteInputs,
			fmt.Sprintf("%s verification canceled", checkerName),
			"", combined, nil
	}
	if errors.Is(runErr, errOutputTruncated) {
		return model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("%s output exceeded max capture size of %d bytes", checkerName, MaxCapturedOutputBytes),
			"", combined, nil
	}

	if errors.Is(runErr, exec.ErrWaitDelay) {
		if findDisqualifyingMarker(combined) != "" || hasNegatedConfirmation(tokenizeStatusWords(combined)) {
			return model.OutcomeFailed, model.ReasonCertificateInvalid,
				fmt.Sprintf("%s rejected proof before its output pipes closed", checkerName),
				"", combined, nil
		}
		return model.OutcomeUnknown, model.ReasonIncompleteInputs,
			fmt.Sprintf("%s exited 0 but output pipes remained open past wait delay", checkerName),
			"", combined, []string{"incomplete_checker_output"}
	}

	outcome, reason, detail := classifyCheckerOutput(format, checkerName, stdout, stderr, runErr)
	if outcome != model.OutcomeProven {
		var unsup []string
		if outcome == model.OutcomeUnknown {
			unsup = []string{"unrecognized_checker_output"}
		}
		return outcome, reason, detail, "", combined, unsup
	}

	checkerVer := probeCheckerVersion(runCtx, execFn, exePath)
	return model.OutcomeProven, model.ReasonNone, detail, checkerVer, combined, nil
}

func classifyCheckerOutput(format Format, checkerName, stdout, stderr string, runErr error) (model.CheckOutcome, model.ReasonCode, string) {
	if runErr != nil {
		return model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("%s rejected proof: %v", checkerName, runErr)
	}

	combined := combineCheckerOutput(stdout, stderr)
	if marker := findDisqualifyingMarker(combined); marker != "" {
		return model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("%s reported %q in output", checkerName, marker)
	}

	tokens := tokenizeStatusWords(combined)
	if hasNegatedConfirmation(tokens) {
		return model.OutcomeFailed, model.ReasonCertificateInvalid,
			fmt.Sprintf("%s output negated proof validity", checkerName)
	}

	var expected string
	switch format {
	case FormatAlethe:
		expected = "valid"
	case FormatCPC:
		expected = "correct"
	case FormatAuto:
		expected = ""
	}
	trimmedOut := strings.TrimSpace(stdout)
	if expected == "" || trimmedOut != expected {
		return model.OutcomeUnknown, model.ReasonUnsupportedSemantics,
			fmt.Sprintf("%s exited 0 without exact %q confirmation output", checkerName, expected)
	}
	return model.OutcomeProven, model.ReasonNone,
		fmt.Sprintf("%s verified %s proof with zero holes", checkerName, format)
}

func findDisqualifyingMarker(text string) string {
	for _, tok := range tokenizeStatusWords(text) {
		switch tok {
		case "holey", "invalid", "error", "incomplete", "hole", "sorry", "trust", "failed", "unsound", "warning", "skipped", "unchecked":
			return tok
		}
		if strings.HasPrefix(tok, "trust_") || strings.HasPrefix(tok, "trust-") ||
			strings.HasPrefix(tok, "hole_") || strings.HasPrefix(tok, "hole-") {
			return tok
		}
	}
	return ""
}

func hasNegatedConfirmation(tokens []string) bool {
	for i := 1; i < len(tokens); i++ {
		if tokens[i] != "valid" && tokens[i] != "correct" {
			continue
		}
		switch tokens[i-1] {
		case "not", "no", "never", "unverified":
			return true
		}
	}
	return false
}

func tokenizeStatusWords(text string) []string {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			cur.WriteByte(c)
		} else {
			flush()
		}
	}
	flush()
	return words
}

func probeCheckerVersion(ctx context.Context, execFn ExecFunc, exePath string) string {
	verCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stdout, _, err := execFn(verCtx, exePath, "--version")
	if err != nil {
		return ""
	}
	var line string
	for raw := range strings.Lines(strings.ReplaceAll(stdout, "\r\n", "\n")) {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			line = trimmed
			break
		}
	}
	if line == "" || len(line) > 80 {
		return ""
	}
	if findDisqualifyingMarker(line) != "" {
		return ""
	}
	hasDigit := false
	for i := 0; i < len(line); i++ {
		if line[i] >= '0' && line[i] <= '9' {
			hasDigit = true
			break
		}
	}
	if !hasDigit {
		return ""
	}
	return model.SanitizeDisplayText(line)
}

var errOutputTruncated = errors.New("checker output exceeded max capture size")

type boundedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	orig := len(p)
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return orig, nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return orig, nil
	}
	_, _ = b.buf.Write(p)
	return orig, nil
}

func (b *boundedBuffer) snapshot() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.truncated
}

func defaultExecCmd(ctx context.Context, exe string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	procGroup{}.configure(cmd)
	outBuf := &boundedBuffer{limit: MaxCapturedOutputBytes}
	errBuf := &boundedBuffer{limit: MaxCapturedOutputBytes}
	runErr := supervisedRunner{}.run(ctx, cmd, outBuf, errBuf)
	outStr, outTrunc := outBuf.snapshot()
	errStr, errTrunc := errBuf.snapshot()
	if (outTrunc || errTrunc) && (runErr == nil || errors.Is(runErr, exec.ErrWaitDelay)) {
		return outStr, errStr, errOutputTruncated
	}
	return outStr, errStr, runErr
}

func combineCheckerOutput(stdout, stderr string) string {
	out := strings.TrimSpace(stdout)
	errOut := strings.TrimSpace(stderr)
	switch {
	case out == "":
		return errOut
	case errOut == "":
		return out
	default:
		return out + "\n" + errOut
	}
}

func truncateOutput(raw string) string {
	if len(raw) <= MaxRetainedOutputBytes {
		return raw
	}
	cut := MaxRetainedOutputBytes
	for cut > 0 && !utf8.RuneStart(raw[cut]) {
		cut--
	}
	return raw[:cut] + "\n... (output truncated)"
}
