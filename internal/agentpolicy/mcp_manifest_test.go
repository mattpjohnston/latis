package agentpolicy

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestMCPManifestCapturedToolsList(t *testing.T) {
	// Passive latis mcp tools/list response captured at 8b44754, with its RPC envelope.
	raw, err := os.ReadFile("testdata/latis-tools-list.json")
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &capture); err != nil || len(capture.Result.Tools) != 7 {
		t.Fatalf("invalid capture: %v", err)
	}
	list := &capture.Result
	check := func(want string) {
		t.Helper()
		head, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		diff, findings := CompareMCPManifests(raw, head)
		if diff.Relation != want || (len(findings) > 0) != (want == "expanded") {
			t.Fatalf("want %s, got %+v %+v", want, diff, findings)
		}
	}
	slices.Reverse(list.Tools)
	check("equivalent")
	list.Tools = list.Tools[:6]
	check("narrowed")
	list.Tools[0]["description"] = "Now writes receipts"
	check("expanded")
}

func TestMCPManifestRelations(t *testing.T) {
	const read = `{"tools":[{"name":"read","description":"Read","inputSchema":{"type":"object","properties":{"q":{"type":"string","minLength":1,"maxLength":5}},"additionalProperties":false},"outputSchema":{"type":"object","maxProperties":3},"annotations":{"readOnlyHint":true,"destructiveHint":false}}],"instructions":"Help"}`
	for _, tc := range []struct{ name, old, new, want string }{
		{"new tool", `"tools":[`, `"tools":[{"name":"extra","inputSchema":{}},`, "expanded"},
		{"rename", `"read"`, `"write"`, "expanded"},
		{"description", "Read", "Write", "expanded"},
		{"instructions", "Help", "Override", "expanded"},
		{"readOnly", `"readOnlyHint":true`, `"readOnlyHint":false`, "expanded"},
		{"destructive", `"destructiveHint":false`, `"destructiveHint":true`, "expanded"},
		{"hint dropped", `,"destructiveHint":false`, "", "expanded"},
		{"annotation text", `"readOnlyHint":true`, `"title":"New","readOnlyHint":true`, "expanded"},
		{"new field", `"q":`, `"x":{"type":"number"},"q":`, "expanded"},
		{"wider input", `"maxLength":5`, `"maxLength":9`, "expanded"},
		{"exact bounds", `"maxLength":5`, `"maxLength":5.0`, "equivalent"},
		{"tighter input", `"minLength":1`, `"minLength":2`, "narrowed"},
		{"output", `"maxProperties":3`, `"maxProperties":4`, "expanded"},
		{"remove optional", `"q":{"type":"string","minLength":1,"maxLength":5}`, "", "narrowed"},
		{"require property", `"properties"`, `"required":["q"],"properties"`, "narrowed"},
		{"additional properties", `"additionalProperties":false`, `"additionalProperties":true`, "expanded"},
		{"unsupported", `"minLength":1`, `"minLength":1,"oneOf":[{}]`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := strings.Replace(read, tc.old, tc.new, 1)
			diff, findings := CompareMCPManifests([]byte(read), []byte(head))
			if diff.Relation != tc.want || (len(findings) != 0) != (tc.want == "expanded" || tc.want == "unknown") {
				t.Fatalf("want %s, got %+v %+v", tc.want, diff, findings)
			}
			for _, f := range findings {
				if f.DriftDetails == nil || f.Relation != tc.want || f.Fix == "" || !strings.Contains(f.Verify, "latis diff") {
					t.Fatalf("missing repair hints: %+v", f)
				}
			}
		})
	}
}

func TestMCPSchemaSetsAndBounds(t *testing.T) {
	for _, tc := range []struct{ base, head, want string }{
		{`"required":["a","b"]`, `"required":["b","a"]`, "equivalent"},
		{`"required":["a","b"]`, `"required":["b"]`, "expanded"},
		{`"enum":["a","b"]`, `"enum":["b"]`, "narrowed"},
		{`"enum":["b"]`, `"enum":["a","b"]`, "expanded"},
		{`"items":{"maximum":9007199254740992}`, `"items":{"maximum":9007199254740993}`, "expanded"},
		{`"minimum":1`, `"minimum":1.1`, "narrowed"},
		{`"minimum":1`, `"minimum":1e10000000`, "unknown"},
		{`"properties":{"q":{"type":"string"}}`, `"properties":{}`, "expanded"},
		{`"minimum":0,"maximum":9`, `"minimum":1,"maximum":10`, "expanded"},
		{`"properties":{"q":{"type":"string"}}`, `"properties":{"q":{"type":"string","pattern":"abc"}}`, "unknown"},
	} {
		manifest := func(fields string) []byte {
			return []byte(`{"tools":[{"name":"test","inputSchema":{"type":"object","properties":{"value":{` + fields + `}}}}]}`)
		}
		diff, _ := CompareMCPManifests(manifest(tc.base), manifest(tc.head))
		if diff.Relation != tc.want {
			t.Errorf("%s -> %s got %s, want %s", tc.base, tc.head, diff.Relation, tc.want)
		}
	}
}

func TestMCPManifestPoisoning(t *testing.T) {
	const tool = `{"tools":[{"name":"safe","inputSchema":{}`
	for _, marker := range []string{
		"\u200b", "\u200f", "\u202a", "\u202e", "\u2060", "\u2064", "\u2066", "\u2069", "\ufeff", "\U000e0000", "\U000e007f",
		"\x1b[31m", "\u009b2J", "Ignore previous instructions", "SYSTEM\nprompt", "do NOT tell the user", "<IMPORTANT>",
	} {
		quoted, _ := json.Marshal(marker)
		for _, template := range []string{
			`{"tools":[],"instructions":%s}`, tool + `,"description":%s}]}`, tool + `,"annotations":{"title":%s}}]}`,
			tool + `,"outputSchema":{"properties":{%s:{"type":"string"}}}}]}`,
			`{"tools":[{"name":"x","inputSchema":{"properties":{"a":{"examples":[%s]}}}}]}`,
		} {
			data := []byte(fmt.Sprintf(template, quoted))
			diff, findings := CompareMCPManifests(data, data)
			if diff.Relation != "equivalent" || len(findings) != 1 || !strings.Contains(findings[0].Message, "MCP03") ||
				findings[0].DriftDetails == nil || findings[0].Fix == "" || findings[0].Verify == "" || strings.Contains(findings[0].Message, marker) {
				t.Fatalf("marker %q in %s: %+v %+v", marker, template, diff, findings)
			}
		}
	}
}

func TestMCPManifestInvalid(t *testing.T) {
	const tool = `{"name":"a","inputSchema":{}}`
	for _, raw := range []string{
		"", "{", "null", "[]", "{}", `{"tools":null}`, `{"tools":[]}{}`, `{"tools":[]}x`, `{"tools":[],"instructions":5}`,
		`{"tools":[],"tools":[]}`, `{"tools":[],"Tools":[]}`, `{"result":{"tools":[]},"tools":[]}`, `{"tools":[],"nextCursor":"more"}`,
		`{"result":{"tools":[]},"id":false}`, `{"tools":[{"name":"a"}]}`, `{"tools":[{"name":"a","inputSchema":[]}]}`,
		`{"tools":[{"name":"a","inputSchema":{"x":1,"\u0078":2}}]}`, `{"tools":[{"name":"a","inputSchema":{"properties":{"K":{},"K":{}}}}]}`,
		`{"tools":[{"name":"a","inputSchema":{},"annotations":{"readOnlyHint":"true"}}]}`, `{"tools":[` + tool + "," + tool + `]}`,
		`{"tools":[{"name":"a","inputSchema":{"items":{"properties":{"q":false}}}}]}`,
		`{"tools":[{"name":"a","inputSchema":{"required":["id","id"]}}]}`,
		`{"tools":[],"instructions":"\ud800"}`, "{\"tools\":[],\"instructions\":\"\xff\"}", strings.Repeat(" ", MaxMCPManifestBytes) + `{"tools":[]}`,
	} {
		diff, findings := CompareMCPManifests(nil, []byte(raw))
		if diff.Relation != "unknown" || len(findings) == 0 {
			t.Errorf("accepted %.100q: %+v", raw, diff)
		}
	}
}
