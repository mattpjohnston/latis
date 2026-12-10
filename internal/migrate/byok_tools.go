package migrate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

func fileModeForWrite(root *os.Root, rel string) fs.FileMode {
	if info, err := root.Lstat(rel); err == nil && info.Mode().IsRegular() {
		if perm := info.Mode().Perm(); perm != 0 {
			return perm
		}
	}
	return 0o644
}

func isReadOnlyTool(name string) bool {
	return name == "read_file" || name == "list_files"
}

func executeRepoTool(root *os.Root, name string, rawArgs json.RawMessage, readOnly bool) string {
	if readOnly && !isReadOnlyTool(name) {
		return "error: write tools are disabled in read-only challenger mode"
	}
	switch name {
	case "read_file":
		var args struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid read_file arguments: " + err.Error()
		}
		rel, err := sanitizeRepoRelPath(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return "error: " + err.Error()
		}
		if len(data) > maxToolFileBytes {
			return string(data[:maxToolFileBytes]) + "\n... (truncated)"
		}
		return string(data)

	case "edit_file":
		var args struct {
			Path    string `json:"path"`
			OldText string `json:"old_text"`
			NewText string `json:"new_text"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid edit_file arguments: " + err.Error()
		}
		rel, err := sanitizeRepoRelPath(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		if args.OldText == "" {
			return "error: old_text is required"
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return "error: " + err.Error()
		}
		src := string(data)
		count := strings.Count(src, args.OldText)
		if count == 0 {
			return fmt.Sprintf("error: old_text not found in %s", rel)
		}
		if count > 1 {
			return fmt.Sprintf("error: old_text matched %d times in %s; provide more surrounding context", count, rel)
		}
		updated := strings.Replace(src, args.OldText, args.NewText, 1)
		if err := root.WriteFile(rel, []byte(updated), fileModeForWrite(root, rel)); err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("ok: edited %s", rel)

	case "write_file":
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return "error: invalid write_file arguments: " + err.Error()
		}
		rel, err := sanitizeRepoRelPath(args.Path)
		if err != nil {
			return "error: " + err.Error()
		}
		dir := filepath.Dir(rel)
		if dir != "." && dir != "" {
			if err := root.MkdirAll(dir, 0o750); err != nil {
				return "error: " + err.Error()
			}
		}
		if err := root.WriteFile(rel, []byte(args.Content), fileModeForWrite(root, rel)); err != nil {
			return "error: " + err.Error()
		}
		return fmt.Sprintf("ok: wrote %s (%d bytes)", rel, len(args.Content))

	case "list_files":
		var args struct {
			Dir string `json:"dir"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return "error: invalid list_files arguments: " + err.Error()
			}
		}
		startDir := "."
		if strings.TrimSpace(args.Dir) != "" && strings.TrimSpace(args.Dir) != "." {
			rel, err := sanitizeRepoRelPath(args.Dir)
			if err != nil {
				return "error: " + err.Error()
			}
			startDir = filepath.ToSlash(rel)
		}
		files := []string{}
		err := fs.WalkDir(root.FS(), startDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Name() == ".git" {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == "vendor" {
					return fs.SkipDir
				}
				return nil
			}
			files = append(files, p)
			if len(files) >= 500 {
				return fs.SkipAll
			}
			return nil
		})
		if err != nil {
			return "error: " + err.Error()
		}
		sort.Strings(files)
		return strings.Join(files, "\n")

	default:
		return fmt.Sprintf("error: unknown tool %q", name)
	}
}

func sanitizeRepoRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path is required")
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("absolute path %q is not allowed", raw)
	}
	cleaned := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes repository root", raw)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", fmt.Errorf("modifying .git path %q is not allowed", raw)
	}
	return filepath.FromSlash(cleaned), nil
}

func toolSpecs() []struct {
	Name        string
	Description string
	Schema      map[string]any
} {
	return []struct {
		Name        string
		Description string
		Schema      map[string]any
	}{
		{
			Name:        "read_file",
			Description: "Read a text file relative to the repository root.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path": map[string]any{"type": "string", "description": "Repository-relative file path"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "edit_file",
			Description: "Replace an exact unique substring inside a repository file.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":     map[string]any{"type": "string", "description": "Repository-relative file path"},
					"old_text": map[string]any{"type": "string", "description": "Exact existing text to replace"},
					"new_text": map[string]any{"type": "string", "description": "Replacement text"},
				},
				"required": []string{"path", "old_text", "new_text"},
			},
		},
		{
			Name:        "write_file",
			Description: "Write complete contents to a repository-relative file.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":    map[string]any{"type": "string", "description": "Repository-relative file path"},
					"content": map[string]any{"type": "string", "description": "Full file contents"},
				},
				"required": []string{"path", "content"},
			},
		},
		{
			Name:        "list_files",
			Description: "List files in the repository or a subdirectory.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"dir": map[string]any{"type": "string", "description": "Optional repository-relative directory"},
				},
			},
		},
	}
}

func openAIToolDefinitions(readOnly bool) []any {
	specs := toolSpecs()
	out := make([]any, 0, len(specs))
	for _, s := range specs {
		if readOnly && !isReadOnlyTool(s.Name) {
			continue
		}
		out = append(out, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        s.Name,
				"description": s.Description,
				"parameters":  s.Schema,
			},
		})
	}
	return out
}

func anthropicToolDefinitions(readOnly bool) []any {
	specs := toolSpecs()
	out := make([]any, 0, len(specs))
	for _, s := range specs {
		if readOnly && !isReadOnlyTool(s.Name) {
			continue
		}
		out = append(out, map[string]any{
			"name":         s.Name,
			"description":  s.Description,
			"input_schema": s.Schema,
		})
	}
	return out
}
