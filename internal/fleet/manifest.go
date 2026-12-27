package fleet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxManifestBytes = 8 * 1024 * 1024

var (
	manifestTopKeys = map[string]bool{
		"version":     true,
		"name":        true,
		"policy":      true,
		"pack":        true,
		"base_branch": true,
		"repos":       true,
	}
	manifestRepoKeys = map[string]bool{
		"id":          true,
		"path":        true,
		"base_branch": true,
		"policy":      true,
		"pack":        true,
		"priority":    true,
		"tags":        true,
		"wave":        true,
		"targets":     true,
	}
)

func decodeManifestStrict(data []byte) (Manifest, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return Manifest{}, errors.New("fleet manifest must be a JSON object")
	}

	if err := validateManifestExactKeys(trimmed); err != nil {
		return Manifest{}, err
	}

	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err != nil {
			return Manifest{}, fmt.Errorf("trailing JSON data: %w", err)
		}
		return Manifest{}, errors.New("unexpected trailing JSON token")
	}
	return m, nil
}

func validateManifestExactKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return errors.New("fleet manifest must be a JSON object")
	}
	seenTop := make(map[string]bool, len(manifestTopKeys))
	for dec.More() {
		keyTok, kErr := dec.Token()
		if kErr != nil {
			return kErr
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("invalid manifest key type %T", keyTok)
		}
		if seenTop[key] {
			return fmt.Errorf("duplicate manifest key %q", key)
		}
		if !manifestTopKeys[key] {
			return fmt.Errorf("unknown manifest key %q", key)
		}
		seenTop[key] = true
		var raw json.RawMessage
		if vErr := dec.Decode(&raw); vErr != nil {
			return vErr
		}
		if key == "repos" {
			if rErr := validateManifestReposKeys(raw); rErr != nil {
				return rErr
			}
		}
	}
	_, err = dec.Token()
	return err
}

func validateManifestReposKeys(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		return err
	}
	for idx, item := range items {
		dec := json.NewDecoder(bytes.NewReader(item))
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("repos[%d]: %w", idx, err)
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			return fmt.Errorf("repos[%d]: expected JSON object", idx)
		}
		seen := make(map[string]bool, len(manifestRepoKeys))
		for dec.More() {
			keyTok, kErr := dec.Token()
			if kErr != nil {
				return fmt.Errorf("repos[%d]: %w", idx, kErr)
			}
			key, ok := keyTok.(string)
			if !ok {
				return fmt.Errorf("repos[%d]: invalid key type %T", idx, keyTok)
			}
			if seen[key] {
				return fmt.Errorf("repos[%d]: duplicate key %q", idx, key)
			}
			if !manifestRepoKeys[key] {
				return fmt.Errorf("repos[%d]: unknown key %q", idx, key)
			}
			seen[key] = true
			var skip json.RawMessage
			if vErr := dec.Decode(&skip); vErr != nil {
				return fmt.Errorf("repos[%d].%s: %w", idx, key, vErr)
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("repos[%d]: %w", idx, err)
		}
	}
	return nil
}

// LoadManifest reads and validates a JSON fleet manifest from path.
// It checks regular-file mode before opening (avoiding FIFO hangs) and verifies os.SameFile.
func LoadManifest(manifestPath string) (*Manifest, error) {
	absPath, err := filepath.Abs(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("resolve manifest path: %w", err)
	}
	preInfo, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("stat fleet manifest %s: %w", manifestPath, err)
	}
	if !preInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("fleet manifest %s must be a regular file", manifestPath)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("open fleet manifest %s: %w", manifestPath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat fleet manifest %s: %w", manifestPath, err)
	}
	if !info.Mode().IsRegular() || !os.SameFile(preInfo, info) {
		return nil, fmt.Errorf("fleet manifest %s must be a regular file", manifestPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read fleet manifest %s: %w", manifestPath, err)
	}
	if len(data) > maxManifestBytes {
		return nil, fmt.Errorf("fleet manifest %s exceeds maximum allowed size (%d bytes)", manifestPath, maxManifestBytes)
	}

	m, err := decodeManifestStrict(data)
	if err != nil {
		return nil, fmt.Errorf("parse fleet manifest %s: %w", manifestPath, err)
	}
	if m.Version == "" {
		m.Version = ManifestVersion
	} else if m.Version != ManifestVersion {
		return nil, fmt.Errorf("unsupported fleet manifest version %q (supported: %q)", m.Version, ManifestVersion)
	}
	if m.Policy != "" {
		if strings.TrimSpace(m.Policy) == "" {
			return nil, fmt.Errorf("manifest policy %q must not be whitespace-only", m.Policy)
		}
		if _, err := policy.Default(m.Policy); err != nil {
			return nil, fmt.Errorf("manifest policy: %w", err)
		}
	}
	if m.Pack != "" {
		if strings.TrimSpace(string(m.Pack)) == "" {
			return nil, fmt.Errorf("manifest pack %q must not be whitespace-only", m.Pack)
		}
		parsedPack, err := policy.ParsePack(string(m.Pack))
		if err != nil {
			return nil, fmt.Errorf("manifest pack: %w", err)
		}
		m.Pack = parsedPack
	}

	baseDir := filepath.Dir(absPath)
	seenIDs := make(map[string]bool, len(m.Repos))
	for i := range m.Repos {
		rt := &m.Repos[i]
		rt.ID = strings.TrimSpace(rt.ID)
		rt.Path = strings.TrimSpace(rt.Path)
		if rt.Path == "" {
			return nil, fmt.Errorf("manifest repos[%d]: path is required", i)
		}
		if !filepath.IsAbs(rt.Path) {
			rt.Path = filepath.Join(baseDir, rt.Path)
		}
		absRepo, absErr := filepath.Abs(rt.Path)
		if absErr != nil {
			return nil, fmt.Errorf("manifest repos[%d]: resolve path %q: %w", i, rt.Path, absErr)
		}
		rt.Path = absRepo
		if rt.ID == "" {
			rt.ID = sanitizeRepoID(filepath.Base(rt.Path))
		}
		if err := ValidateRepoID(rt.ID); err != nil {
			return nil, fmt.Errorf("manifest repos[%d]: %w", i, err)
		}
		if seenIDs[rt.ID] {
			return nil, fmt.Errorf("manifest contains duplicate repo id %q", rt.ID)
		}
		seenIDs[rt.ID] = true
		if rt.Wave < 0 || rt.Wave > 3 {
			return nil, fmt.Errorf("manifest repo %q: invalid wave %d (valid: 0..3)", rt.ID, rt.Wave)
		}
		if rt.Policy != "" {
			if strings.TrimSpace(rt.Policy) == "" {
				return nil, fmt.Errorf("manifest repo %q policy %q must not be whitespace-only", rt.ID, rt.Policy)
			}
			if _, err := policy.Default(rt.Policy); err != nil {
				return nil, fmt.Errorf("manifest repo %q policy: %w", rt.ID, err)
			}
		}
		if rt.Pack != "" {
			if strings.TrimSpace(string(rt.Pack)) == "" {
				return nil, fmt.Errorf("manifest repo %q pack %q must not be whitespace-only", rt.ID, rt.Pack)
			}
			parsedPack, err := policy.ParsePack(string(rt.Pack))
			if err != nil {
				return nil, fmt.Errorf("manifest repo %q pack: %w", rt.ID, err)
			}
			rt.Pack = parsedPack
		}
		rt.Tags = normalizeTags(rt.Tags)
	}
	return &m, nil
}

// DiscoverReposDir discovers immediate child git repositories inside dir (sorted by RepoID).
func DiscoverReposDir(dir string) ([]RepoTarget, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve repos-dir: %w", err)
	}
	info, err := os.Stat(absDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("--repos-dir %q must be an existing directory", dir)
	}
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil, fmt.Errorf("read repos-dir %s: %w", dir, err)
	}
	var out []RepoTarget
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		childPath := filepath.Join(absDir, e.Name())
		if _, gitErr := os.Stat(filepath.Join(childPath, ".git")); gitErr != nil {
			continue
		}
		id := sanitizeRepoID(e.Name())
		if err := ValidateRepoID(id); err != nil {
			continue
		}
		out = append(out, RepoTarget{
			ID:   id,
			Path: childPath,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// ResolveTargets merges --manifest, --repos-dir, and explicit --repos inputs into
// a validated, deduplicated, tag-filtered slice of RepoTarget definitions.
func ResolveTargets(opts Options) (string, string, []RepoTarget, error) {
	fleetName, defaultPolicy, _, targets, err := resolveTargetsWithPack(opts)
	if err != nil {
		return "", "", nil, err
	}
	return fleetName, defaultPolicy, targets, nil
}

func resolveTargetsWithPack(opts Options) (string, string, model.PackID, []RepoTarget, error) {
	fleetName := strings.TrimSpace(opts.FleetName)
	defaultPolicy := strings.TrimSpace(opts.PolicyName)
	defaultBase := strings.TrimSpace(opts.BaseBranch)
	var manifestPack model.PackID

	var rawTargets []RepoTarget

	if strings.TrimSpace(opts.ManifestPath) != "" {
		m, err := LoadManifest(opts.ManifestPath)
		if err != nil {
			return "", "", "", nil, err
		}
		if fleetName == "" {
			fleetName = m.Name
		}
		if defaultPolicy == "" {
			defaultPolicy = m.Policy
		}
		if m.Pack != "" {
			manifestPack = m.Pack
		}
		if defaultBase == "" {
			defaultBase = m.BaseBranch
		}
		rawTargets = append(rawTargets, m.Repos...)
	}

	if strings.TrimSpace(opts.ReposDir) != "" {
		discovered, err := DiscoverReposDir(opts.ReposDir)
		if err != nil {
			return "", "", "", nil, err
		}
		rawTargets = append(rawTargets, discovered...)
	}

	for _, p := range opts.RepoPaths {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		absPath, err := filepath.Abs(trimmed)
		if err != nil {
			return "", "", "", nil, fmt.Errorf("resolve repo path %q: %w", p, err)
		}
		id := sanitizeRepoID(filepath.Base(absPath))
		rawTargets = append(rawTargets, RepoTarget{
			ID:   id,
			Path: absPath,
		})
	}

	if len(rawTargets) == 0 {
		return "", "", "", nil, errors.New("at least one repository is required via --manifest, --repos-dir, or --repos")
	}

	if fleetName == "" {
		fleetName = "latis-fleet"
	}
	if defaultPolicy == "" {
		defaultPolicy = string(policy.ProfileNSAHybrid2026)
	}
	if _, err := policy.Default(defaultPolicy); err != nil {
		return "", "", "", nil, err
	}
	defaultPack := model.PackPQC
	if opts.Pack != "" {
		parsedPack, err := policy.ParsePack(string(opts.Pack))
		if err != nil {
			return "", "", "", nil, err
		}
		defaultPack = parsedPack
	} else if manifestPack != "" {
		defaultPack = manifestPack
	}
	if defaultBase == "" {
		defaultBase = "main"
	}

	filterTags := normalizeTags(opts.Tags)
	seenPath := make(map[string]bool, len(rawTargets))
	seenID := make(map[string]bool, len(rawTargets))
	targets := make([]RepoTarget, 0, len(rawTargets))

	for _, rt := range rawTargets {
		absPath, err := filepath.Abs(rt.Path)
		if err != nil {
			return "", "", "", nil, fmt.Errorf("resolve repo %q path: %w", rt.ID, err)
		}
		if seenPath[absPath] {
			continue
		}
		info, statErr := os.Stat(absPath)
		if statErr != nil || !info.IsDir() {
			return "", "", "", nil, fmt.Errorf("repository %q path %q must be an existing directory", rt.ID, rt.Path)
		}
		id := rt.ID
		if id == "" {
			id = sanitizeRepoID(filepath.Base(absPath))
		}
		if err := ValidateRepoID(id); err != nil {
			return "", "", "", nil, err
		}
		if seenID[id] {
			return "", "", "", nil, fmt.Errorf("duplicate repository id %q across fleet inputs (use explicit unique ids in --manifest)", id)
		}
		rt.ID = id
		rt.Path = absPath
		if rt.BaseBranch == "" {
			rt.BaseBranch = defaultBase
		}
		if rt.Policy == "" {
			rt.Policy = defaultPolicy
		}
		if _, polErr := policy.Default(rt.Policy); polErr != nil {
			return "", "", "", nil, fmt.Errorf("repo %q policy: %w", rt.ID, polErr)
		}
		if rt.Pack == "" {
			rt.Pack = defaultPack
		} else {
			parsedPack, packErr := policy.ParsePack(string(rt.Pack))
			if packErr != nil {
				return "", "", "", nil, fmt.Errorf("repo %q pack: %w", rt.ID, packErr)
			}
			rt.Pack = parsedPack
		}
		rt.Tags = normalizeTags(rt.Tags)
		if len(filterTags) > 0 && !hasAnyTag(rt.Tags, filterTags) {
			continue
		}
		seenPath[absPath] = true
		seenID[id] = true
		targets = append(targets, rt)
	}

	if len(targets) == 0 {
		return "", "", "", nil, fmt.Errorf("no repositories matched tag filter %v", filterTags)
	}

	return fleetName, defaultPolicy, defaultPack, targets, nil
}

func sanitizeRepoID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	res := b.String()
	for strings.Contains(res, "..") {
		res = strings.ReplaceAll(res, "..", "-")
	}
	res = strings.Trim(res, ".-")
	if res == "" {
		return "repo"
	}
	return res
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func hasAnyTag(repoTags, wantTags []string) bool {
	if len(wantTags) == 0 {
		return true
	}
	set := make(map[string]bool, len(repoTags))
	for _, t := range repoTags {
		set[t] = true
	}
	for _, w := range wantTags {
		if set[w] {
			return true
		}
	}
	return false
}
