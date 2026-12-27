package mcp_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/mcp"
)

func FuzzMCPJSONRPCRequest(f *testing.F) {
	dir := f.TempDir()
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"latis_scan","arguments":{"subpath":"../x"}}}`))
	f.Add([]byte(`{bad json`))
	f.Add([]byte(`[0]`))
	f.Add([]byte(strings.Repeat("x", 1024)))

	srv, err := mcp.NewServer(mcp.Config{
		RepoRoot:        dir,
		AllowExec:       false,
		MaxRequestBytes: 512,
	})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		var out bytes.Buffer
		_ = srv.Serve(t.Context(), bytes.NewReader(data), &out)
		for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			var obj map[string]any
			if err := json.Unmarshal([]byte(line), &obj); err == nil {
				if obj["jsonrpc"] != "2.0" {
					t.Fatalf("MCP emitted non-2.0 envelope: %+v", obj)
				}
				continue
			}
			var batch []map[string]any
			if err := json.Unmarshal([]byte(line), &batch); err != nil || len(batch) == 0 {
				t.Fatalf("MCP emitted invalid JSON-RPC payload %q: %v", line, err)
			}
			for _, item := range batch {
				if item["jsonrpc"] != "2.0" {
					t.Fatalf("MCP emitted non-2.0 batch envelope: %+v", item)
				}
			}
		}
	})
}
