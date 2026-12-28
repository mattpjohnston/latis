package tofudiff

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

var (
	errBudgetExceeded     = errors.New("tofu plan budget exceeded")
	errExecDisabled       = errors.New("tofu binary plan rendering disabled under --no-exec")
	errCheckerUnavailable = errors.New("tofu executable not found on PATH")
	errUnsupportedFormat  = errors.New("unsupported OpenTofu/Terraform plan format")
	errIncompletePlan     = errors.New("incomplete OpenTofu/Terraform plan")
)

func readBoundedRegularFile(filePath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(filePath) == "" || strings.ContainsRune(filePath, 0) {
		return nil, errors.New("invalid plan file path")
	}
	lstatInfo, err := os.Lstat(filePath)
	if err != nil {
		return nil, fmt.Errorf("stat plan file %q: %w", filePath, err)
	}
	if lstatInfo.Mode()&os.ModeSymlink != 0 || !lstatInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("plan file %q must be a regular file", filePath)
	}
	if lstatInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: plan file %q exceeds max size of %d bytes", errBudgetExceeded, filePath, maxBytes)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open plan file %q: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened plan file %q: %w", filePath, err)
	}
	if !fdInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fdInfo) {
		return nil, fmt.Errorf("plan file %q changed during open or is not a regular file", filePath)
	}
	if fdInfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: plan file %q exceeds max size of %d bytes", errBudgetExceeded, filePath, maxBytes)
	}

	limit := maxBytes
	if limit < math.MaxInt64 {
		limit++
	}
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, fmt.Errorf("read plan file %q: %w", filePath, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: plan file %q exceeds max size of %d bytes", errBudgetExceeded, filePath, maxBytes)
	}
	return data, nil
}

func isBinaryTFPlan(filePath string, data []byte) bool {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(filePath)), ".tfplan") {
		return true
	}
	// OpenTofu/Terraform saved plans are ZIP archives beginning with PK\x03\x04.
	return len(data) >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 0x03 && data[3] == 0x04
}

func defaultExecCmd(ctx context.Context, binary, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, binary, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	var stdout cappedBuffer
	stdout.limit = MaxPlanBytes + 1
	var stderr cappedBuffer
	stderr.limit = 64 * 1024
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.buf.String())
		if detail != "" {
			return nil, fmt.Errorf("%s %s: %w (%s)", binary, strings.Join(args, " "), err, detail)
		}
		return nil, fmt.Errorf("%s %s: %w", binary, strings.Join(args, " "), err)
	}
	if stdout.overflow {
		return nil, fmt.Errorf("%w: rendered plan output exceeds max size of %d bytes", errBudgetExceeded, MaxPlanBytes)
	}
	return stdout.buf.Bytes(), nil
}

type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if c.limit <= 0 {
		return origLen, nil
	}
	rem := c.limit - c.buf.Len()
	if rem <= 0 {
		c.overflow = true
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
		c.overflow = true
	}
	_, err := c.buf.Write(p)
	if err != nil {
		return 0, err
	}
	return origLen, nil
}

func maybeRenderPlanBytes(ctx context.Context, filePath string, data []byte, opts Options) ([]byte, bool, error) {
	if !isBinaryTFPlan(filePath, data) {
		return data, false, nil
	}
	if opts.NoExec {
		return nil, false, errExecDisabled
	}
	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	binary, err := lookPath("tofu")
	if err != nil {
		return nil, false, fmt.Errorf("%w: %w", errCheckerUnavailable, err)
	}
	execCmd := opts.ExecCmd
	if execCmd == nil {
		execCmd = defaultExecCmd
	}

	// Always materialize the already-validated captured bytes into a private temp file
	// so `tofu show -json` never re-opens a mutable caller pathname (TOCTOU).
	// Prefer opts.WorkDir (or the original plan directory) when it exists so offline
	// `.terraform/` providers remain discoverable.
	workDir := ""
	if opts.WorkDir != "" {
		if info, statErr := os.Stat(opts.WorkDir); statErr == nil && info.IsDir() {
			workDir = opts.WorkDir
		}
	}
	if workDir == "" && filePath != "" {
		if abs, absErr := filepath.Abs(filePath); absErr == nil {
			workDir = filepath.Dir(abs)
		}
	}
	tmpDir, mkErr := os.MkdirTemp("", "latis-tofu-plan-*")
	if mkErr != nil {
		return nil, false, fmt.Errorf("create temp dir for binary tfplan: %w", mkErr)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	targetPath := filepath.Join(tmpDir, "plan.tfplan")
	if writeErr := os.WriteFile(targetPath, data, 0o600); writeErr != nil {
		return nil, false, fmt.Errorf("write temp binary tfplan: %w", writeErr)
	}
	if workDir == "" {
		workDir = tmpDir
	}

	rendered, runErr := execCmd(ctx, binary, workDir, "show", "-json", targetPath)
	if runErr != nil {
		return nil, true, runErr
	}
	if len(rendered) > MaxPlanBytes {
		return nil, true, fmt.Errorf("%w: rendered plan output exceeds max size of %d bytes", errBudgetExceeded, MaxPlanBytes)
	}
	return rendered, true, nil
}

func parsePlanDocument(data []byte) (PlanDocument, error) {
	if len(data) > MaxPlanBytes {
		return PlanDocument{}, fmt.Errorf("%w: plan JSON exceeds max size of %d bytes", errBudgetExceeded, MaxPlanBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return PlanDocument{}, errors.New("plan JSON is empty")
	}
	if trimmed[0] != '{' {
		return PlanDocument{}, errors.New("plan JSON must be an object")
	}
	var doc PlanDocument
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return PlanDocument{}, fmt.Errorf("decode plan JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return PlanDocument{}, errors.New("plan JSON contains trailing data")
	}
	if doc.Errored != nil && *doc.Errored {
		return PlanDocument{}, fmt.Errorf("%w: plan JSON reports errored=true", errIncompletePlan)
	}
	if doc.Complete != nil && !*doc.Complete {
		return PlanDocument{}, fmt.Errorf("%w: plan JSON reports complete=false", errIncompletePlan)
	}
	if doc.FormatVersion != "" {
		major, _, _ := strings.Cut(strings.TrimSpace(doc.FormatVersion), ".")
		if major != "1" {
			return PlanDocument{}, fmt.Errorf("%w: format_version %q (expected 1.x)", errUnsupportedFormat, doc.FormatVersion)
		}
	}
	if doc.ResourceChanges == nil && doc.PlannedValues == nil && doc.Values == nil {
		return PlanDocument{}, fmt.Errorf("%w: JSON document lacks resource_changes, planned_values, and values", errIncompletePlan)
	}
	for i, rc := range doc.ResourceChanges {
		if strings.TrimSpace(rc.Address) == "" && (strings.TrimSpace(rc.Type) == "" || strings.TrimSpace(rc.Name) == "") {
			return PlanDocument{}, fmt.Errorf("%w: resource_changes[%d] missing address/type", errIncompletePlan, i)
		}
		if strings.TrimSpace(rc.Type) == "" {
			return PlanDocument{}, fmt.Errorf("%w: resource_changes[%d] missing resource type", errIncompletePlan, i)
		}
		if rc.Change == nil {
			return PlanDocument{}, fmt.Errorf("%w: resource_changes[%d] (%s) missing change object", errIncompletePlan, i, rc.Address)
		}
		if rc.Change.Actions == nil && rc.Change.Before == nil && rc.Change.After == nil && rc.Change.AfterUnknown == nil {
			return PlanDocument{}, fmt.Errorf("%w: resource_changes[%d] (%s) has empty change object", errIncompletePlan, i, rc.Address)
		}
	}
	return doc, nil
}

func extractSinglePlanPairs(doc PlanDocument) ([]resourcePair, error) {
	if doc.ResourceChanges == nil {
		return nil, fmt.Errorf("%w: single state snapshot has no resource_changes; pass --base-plan and --head-plan", errIncompletePlan)
	}
	pairs := make([]resourcePair, 0, len(doc.ResourceChanges))
	for _, rc := range doc.ResourceChanges {
		if rc.Deposed != "" {
			continue
		}
		if rc.Mode != "" && rc.Mode != "managed" {
			continue
		}
		if len(rc.Change.Actions) == 1 && (rc.Change.Actions[0] == "no-op" || rc.Change.Actions[0] == "read") {
			if !hasAnyTrueLeaf(rc.Change.AfterUnknown) && jsonEqualCanonical(rc.Change.Before, rc.Change.After) {
				continue
			}
		}
		addr := rc.Address
		if addr == "" {
			addr = rc.Type + "." + rc.Name
		}
		pairs = append(pairs, resourcePair{
			Address:      addr,
			Type:         rc.Type,
			Actions:      rc.Change.Actions,
			Before:       rc.Change.Before,
			After:        rc.Change.After,
			AfterUnknown: rc.Change.AfterUnknown,
		})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].Address < pairs[j].Address
	})
	return pairs, nil
}

type stateSnapshot struct {
	Type    string
	Values  map[string]any
	Unknown map[string]any
}

func collectModuleResources(mod *StateModule, out map[string]stateSnapshot) error {
	if mod == nil {
		return nil
	}
	for i, r := range mod.Resources {
		if r.DeposedKey != "" {
			continue
		}
		if r.Mode != "" && r.Mode != "managed" {
			continue
		}
		if strings.TrimSpace(r.Address) == "" || strings.TrimSpace(r.Type) == "" {
			return fmt.Errorf("%w: state resource[%d] missing address or type", errIncompletePlan, i)
		}
		if r.Values == nil {
			return fmt.Errorf("%w: state resource %q missing values object", errIncompletePlan, r.Address)
		}
		out[r.Address] = stateSnapshot{
			Type:   r.Type,
			Values: r.Values,
		}
	}
	for i := range mod.ChildModules {
		if err := collectModuleResources(&mod.ChildModules[i], out); err != nil {
			return err
		}
	}
	return nil
}

func extractResultingState(doc PlanDocument) (map[string]stateSnapshot, error) {
	out := make(map[string]stateSnapshot)
	if doc.Values != nil && doc.Values.RootModule != nil {
		if err := collectModuleResources(doc.Values.RootModule, out); err != nil {
			return nil, err
		}
	}
	if doc.PlannedValues != nil && doc.PlannedValues.RootModule != nil {
		if err := collectModuleResources(doc.PlannedValues.RootModule, out); err != nil {
			return nil, err
		}
	}
	for _, rc := range doc.ResourceChanges {
		if rc.Deposed != "" {
			continue
		}
		if rc.Mode != "" && rc.Mode != "managed" {
			continue
		}
		addr := rc.Address
		if addr == "" {
			addr = rc.Type + "." + rc.Name
		}
		if len(rc.Change.Actions) == 1 && rc.Change.Actions[0] == "delete" {
			delete(out, addr)
			continue
		}
		snap := out[addr]
		snap.Type = rc.Type
		if snap.Values == nil && rc.Change.After != nil {
			snap.Values = rc.Change.After
		}
		if rc.Change.AfterUnknown != nil {
			snap.Unknown = rc.Change.AfterUnknown
		}
		out[addr] = snap
	}
	return out, nil
}

func extractTwoPlanPairs(baseDoc, headDoc PlanDocument) ([]resourcePair, error) {
	baseState, err := extractResultingState(baseDoc)
	if err != nil {
		return nil, fmt.Errorf("base state: %w", err)
	}
	headState, err := extractResultingState(headDoc)
	if err != nil {
		return nil, fmt.Errorf("head state: %w", err)
	}

	addrSet := make(map[string]struct{}, len(baseState)+len(headState))
	for addr := range baseState {
		addrSet[addr] = struct{}{}
	}
	for addr := range headState {
		addrSet[addr] = struct{}{}
	}
	addrs := make([]string, 0, len(addrSet))
	for addr := range addrSet {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)

	pairs := make([]resourcePair, 0, len(addrs))
	for _, addr := range addrs {
		b, hasB := baseState[addr]
		h, hasH := headState[addr]
		resType := h.Type
		if resType == "" {
			resType = b.Type
		}
		var actions []string
		switch {
		case !hasB && hasH:
			actions = []string{"create"}
		case hasB && !hasH:
			actions = []string{"delete"}
		default:
			actions = []string{"update"}
		}
		pairs = append(pairs, resourcePair{
			Address:      addr,
			Type:         resType,
			Actions:      actions,
			Before:       b.Values,
			After:        h.Values,
			AfterUnknown: h.Unknown,
			BaseUnknown:  b.Unknown,
		})
	}
	return pairs, nil
}

func hasAnyTrueLeaf(m map[string]any) bool {
	for _, v := range m {
		if valueHasTrueLeaf(v) {
			return true
		}
	}
	return false
}

func valueHasTrueLeaf(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for _, elem := range x {
			if valueHasTrueLeaf(elem) {
				return true
			}
		}
	case map[string]any:
		for _, elem := range x {
			if valueHasTrueLeaf(elem) {
				return true
			}
		}
	}
	return false
}

func hasUnknownAttr(unknown map[string]any, key string) bool {
	if len(unknown) == 0 {
		return false
	}
	return valueHasTrueLeaf(unknown[key])
}

func collectSecurityUnknowns(addr, label string, unknown map[string]any, attrs []string, st *diffState) {
	if len(unknown) == 0 {
		return
	}
	if len(attrs) == 0 {
		if hasAnyTrueLeaf(unknown) {
			st.addUnsupported("after_unknown:"+addr, true)
		}
		return
	}
	attrSet := make(map[string]bool, len(attrs))
	for _, a := range attrs {
		attrSet[a] = true
	}
	keys := make([]string, 0, len(unknown))
	for k := range unknown {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !attrSet[k] {
			continue
		}
		if valueHasTrueLeaf(unknown[k]) {
			if label == "base" {
				st.addUnsupported("base_after_unknown:"+addr+"."+k, true)
			} else {
				st.addUnsupported("after_unknown:"+addr+"."+k, true)
			}
		}
	}
}

func asString(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func asBool(v any) (bool, bool) {
	b, ok := v.(bool)
	return b, ok
}

func asInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		if x < math.MinInt || x > math.MaxInt {
			return 0, false
		}
		return int(x), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) || math.Trunc(x) != x || x < math.MinInt || x > math.MaxInt {
			return 0, false
		}
		return int(x), true
	case json.Number:
		i, err := x.Int64()
		if err != nil || i < math.MinInt || i > math.MaxInt {
			return 0, false
		}
		return int(i), true
	default:
		return 0, false
	}
}

func asStringSlice(v any) ([]string, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case string:
		return []string{x}, true
	case []string:
		return x, true
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			s, ok := elem.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func asMapSlice(v any) ([]map[string]any, bool) {
	switch x := v.(type) {
	case nil:
		return nil, true
	case map[string]any:
		return []map[string]any{x}, true
	case []any:
		out := make([]map[string]any, 0, len(x))
		for _, elem := range x {
			m, ok := elem.(map[string]any)
			if !ok {
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	default:
		return nil, false
	}
}
