package quintgate

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDetectModelChangesScale400FileChain(t *testing.T) {
	t.Parallel()

	buildChain := func(withPathless bool) loadedProject {
		const chainLen = 400
		var proj loadedProject
		proj.files = make([]loadedSpecFile, 0, chainLen)
		for i := range chainLen {
			var b strings.Builder
			if withPathless && i == chainLen-1 {
				b.WriteString("module LocalDefs {\n  pure val baseVal: int = 1\n}\n")
			}
			fmt.Fprintf(&b, "module M%03d {\n", i)
			if i+1 < chainLen {
				fmt.Fprintf(&b, "  import M%03d.* from \"./F%03d\"\n", i+1, i+1)
			} else if withPathless {
				b.WriteString("  import LocalDefs.*\n")
			}
			fmt.Fprintf(&b, "  pure val c%03d: int = %d\n", i, i)
			fmt.Fprintf(&b, "  val inv%03d = c%03d >= 0\n", i, i)
			b.WriteString("}\n")
			rel := fmt.Sprintf("F%03d.qnt", i)
			parsed, err := ParseSpec(rel, []byte(b.String()))
			if err != nil {
				t.Fatalf("ParseSpec %s: %v", rel, err)
			}
			proj.files = append(proj.files, loadedSpecFile{relPath: rel, parsed: parsed})
			proj.decls = append(proj.decls, parsed.Declarations...)
		}
		return proj
	}

	t.Run("explicit_from_imports_400_file_chain", func(t *testing.T) {
		t.Parallel()
		proj := buildChain(false)
		start := time.Now()
		changes := detectModelChanges(&proj, &proj, nil, "")
		elapsed := time.Since(start)
		t.Logf("400-file chain detectModelChanges (from-imports) elapsed: %s", elapsed)
		if len(changes) != 0 {
			t.Fatalf("expected 0 model_changes on identical 400-file chain, got %d", len(changes))
		}
		if elapsed >= time.Second {
			t.Fatalf("400-file chain detectModelChanges took %s (want < 1s)", elapsed)
		}
	})

	t.Run("with_pathless_import_400_file_chain", func(t *testing.T) {
		t.Parallel()
		proj := buildChain(true)
		start := time.Now()
		changes := detectModelChanges(&proj, &proj, nil, "")
		elapsed := time.Since(start)
		t.Logf("400-file chain detectModelChanges (with pathless import) elapsed: %s", elapsed)
		if len(changes) != 0 {
			t.Fatalf("expected 0 model_changes on identical 400-file chain with pathless import, got %d", len(changes))
		}
		if elapsed >= time.Second {
			t.Fatalf("400-file chain with pathless import took %s (want < 1s)", elapsed)
		}
	})
}
