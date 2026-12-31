package quintgate

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

func TestDetectModelChangesScale400FileChain(t *testing.T) {
	// Run sequentially so wall-clock latency assertions are not inflated by
	// CPU contention with parallel git-backed tests under -race.

	buildChain := func(mode string) loadedProject {
		const chainLen = 400
		var proj loadedProject
		proj.files = make([]loadedSpecFile, 0, chainLen+1)
		if mode == "cross_pathless" {
			sharedSrc := "module SharedTag {\n  pure val tag: int = 1\n}\nmodule Shared {\n  pure val k: int = 1\n}\n"
			parsed, err := ParseSpec("shared.qnt", []byte(sharedSrc))
			if err != nil {
				t.Fatalf("ParseSpec shared.qnt: %v", err)
			}
			proj.files = append(proj.files, loadedSpecFile{relPath: "shared.qnt", parsed: parsed})
			proj.decls = append(proj.decls, parsed.Declarations...)
		}
		for i := range chainLen {
			var b strings.Builder
			if mode == "all_local_pathless" || (mode == "tail_pathless" && i == chainLen-1) {
				b.WriteString("module LocalDefs {\n  pure val baseVal: int = 1\n}\n")
			}
			if mode == "cross_pathless" && i == chainLen-1 {
				b.WriteString("module SharedLoader {\n  import SharedTag from \"./shared\"\n}\n")
			}
			fmt.Fprintf(&b, "module M%03d {\n", i)
			if i+1 < chainLen {
				fmt.Fprintf(&b, "  import M%03d.* from \"./F%03d\"\n", i+1, i+1)
			}
			if mode == "all_local_pathless" || (mode == "tail_pathless" && i == chainLen-1) {
				b.WriteString("  import LocalDefs.*\n")
			}
			if mode == "cross_pathless" {
				b.WriteString("  import Shared.*\n")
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

	cases := []struct {
		name string
		mode string
	}{
		{name: "explicit_from_imports_400_file_chain", mode: "from_only"},
		{name: "with_pathless_import_400_file_chain", mode: "tail_pathless"},
		{name: "all_local_pathless_400_file_chain", mode: "all_local_pathless"},
		{name: "cross_file_pathless_400_file_chain", mode: "cross_pathless"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proj := buildChain(tc.mode)
			start := time.Now()
			changes := detectModelChanges(&proj, &proj, nil, "")
			elapsed := time.Since(start)
			t.Logf("%s detectModelChanges elapsed: %s", tc.name, elapsed)
			if len(changes) != 0 {
				t.Fatalf("expected 0 model_changes on identical 400-file chain (%s), got %d", tc.mode, len(changes))
			}
			if elapsed >= time.Second {
				t.Fatalf("%s detectModelChanges took %s (want < 1s)", tc.name, elapsed)
			}
		})
	}
}

func TestDetectModelChangesRandomizedRootAndLoaderInvariants(t *testing.T) {
	t.Parallel()

	const iterations = 1000
	rng := rand.New(rand.NewPCG(83, 2026))

	const (
		libSrc   = "module B {\n  pure val tag: int = 1\n}\nmodule A {\n  pure val delta: int = 2\n}\n"
		otherSrc = "module B {\n  pure val tag: int = 1\n}\nmodule A {\n  pure val delta: int = 1\n}\n"
	)

	type specCfg struct {
		loaderTarget string // "", "./lib", "./other"
		importA      bool
		localDefs    bool
		hasInv       bool
		extraInv     bool
		fromEdges    []int
	}

	buildProj := func(t *testing.T, specs []specCfg, addNewSpecTarget int) loadedProject {
		t.Helper()
		var proj loadedProject
		addFile := func(rel, src string) {
			parsed, err := ParseSpec(rel, []byte(src))
			if err != nil {
				t.Fatalf("ParseSpec %s: %v\n%s", rel, err, src)
			}
			proj.files = append(proj.files, loadedSpecFile{relPath: rel, parsed: parsed})
			proj.decls = append(proj.decls, parsed.Declarations...)
		}
		addFile("lib.qnt", libSrc)
		addFile("other.qnt", otherSrc)
		for i, sc := range specs {
			var b strings.Builder
			if sc.loaderTarget != "" {
				fmt.Fprintf(&b, "module Load%d {\n  import B from %q\n}\n", i, sc.loaderTarget)
			}
			if sc.localDefs {
				fmt.Fprintf(&b, "module Local%d {\n  pure val lv: int = %d\n}\n", i, i)
			}
			fmt.Fprintf(&b, "module S%d {\n", i)
			if sc.importA {
				b.WriteString("  import A.*\n")
			}
			if sc.localDefs {
				fmt.Fprintf(&b, "  import Local%d.*\n", i)
			}
			for _, dst := range sc.fromEdges {
				fmt.Fprintf(&b, "  import S%d.* from \"./S%d\"\n", dst, dst)
			}
			fmt.Fprintf(&b, "  var x%d: int\n", i)
			fmt.Fprintf(&b, "  action init = x%d' = 0\n", i)
			fmt.Fprintf(&b, "  action step = x%d' = x%d + 1\n", i, i)
			if sc.hasInv {
				fmt.Fprintf(&b, "  val s%dInv = x%d >= 0\n", i, i)
			}
			if sc.extraInv {
				fmt.Fprintf(&b, "  val extra%dInv = x%d >= -1\n", i, i)
			}
			b.WriteString("}\n")
			addFile(fmt.Sprintf("S%d.qnt", i), b.String())
		}
		if addNewSpecTarget >= 0 {
			src := fmt.Sprintf("module NewSpec {\n  import S%d.* from \"./S%d\"\n  val newSpecInv = x%d >= 0\n}\n",
				addNewSpecTarget, addNewSpecTarget, addNewSpecTarget)
			addFile("NewSpec.qnt", src)
		}
		return proj
	}

	for iter := range iterations {
		n := 2 + rng.IntN(4) // 2..5 spec files
		baseSpecs := make([]specCfg, n)
		var loaderIdxs []int
		for i := range n {
			sc := specCfg{
				localDefs: rng.IntN(2) == 0,
				hasInv:    rng.IntN(2) == 0,
			}
			if rng.IntN(3) != 0 {
				if rng.IntN(2) == 0 {
					sc.loaderTarget = "./lib"
				} else {
					sc.loaderTarget = "./other"
				}
				sc.importA = true
				loaderIdxs = append(loaderIdxs, i)
			}
			for j := i + 1; j < n; j++ {
				if rng.IntN(3) == 0 {
					sc.fromEdges = append(sc.fromEdges, j)
				}
			}
			baseSpecs[i] = sc
		}
		if len(loaderIdxs) == 0 {
			baseSpecs[0].loaderTarget = "./lib"
			baseSpecs[0].importA = true
			loaderIdxs = append(loaderIdxs, 0)
		}

		baseProj := buildProj(t, baseSpecs, -1)

		// Property 1: adding invariants to existing files only -> 0 false positives.
		invOnlySpecs := make([]specCfg, n)
		copy(invOnlySpecs, baseSpecs)
		numAdd := 1 + rng.IntN(n)
		for k := range numAdd {
			idx := (iter + k) % n
			invOnlySpecs[idx].extraInv = true
		}
		invOnlyHead := buildProj(t, invOnlySpecs, -1)
		if ch := detectModelChanges(&baseProj, &invOnlyHead, nil, ""); len(ch) != 0 {
			t.Fatalf("iter %d: invariant-only addition emitted %d spurious model_changes: %+v", iter, len(ch), ch)
		}

		// Property 2: adding a brand-new spec file importing an already-reachable module
		// must not mark any pre-existing module S0..Sn-1 as modified.
		baseRoots := collectProjectRoots(&baseProj, nil, false)
		baseRootFiles := make([]string, 0, len(baseRoots))
		for rf := range baseRoots {
			baseRootFiles = append(baseRootFiles, rf)
		}
		baseClosure, _, _ := reachableModules(&baseProj, baseRoots, baseRootFiles)
		var reachableIdx []int
		for i := range n {
			if baseClosure[fmt.Sprintf("S%d.qnt\x00S%d", i, i)] {
				reachableIdx = append(reachableIdx, i)
			}
		}
		if len(reachableIdx) > 0 {
			target := reachableIdx[rng.IntN(len(reachableIdx))]
			newSpecHead := buildProj(t, baseSpecs, target)
			for _, mc := range detectModelChanges(&baseProj, &newSpecHead, nil, "") {
				if mc.QualifiedName != "NewSpec" && !strings.HasPrefix(mc.QualifiedName, "NewSpec.") {
					t.Fatalf("iter %d: adding NewSpec importing S%d spuriously flagged %+v", iter, target, mc)
				}
			}
		}

		// Property 3: adding an invariant AND repointing loader(s) (including opposing swaps
		// when 2+ loaders exist) must never hide the loader change. Ensure files with a
		// swapped loader do not simultaneously import another loader via fromEdges (which
		// would load both lib.qnt and other.qnt into the same file in both base and head).
		repointSpecs := make([]specCfg, n)
		copy(repointSpecs, baseSpecs)
		if len(loaderIdxs) >= 2 && iter%2 == 0 {
			i0, i1 := loaderIdxs[0], loaderIdxs[1]
			baseSwapSpecs := make([]specCfg, n)
			copy(baseSwapSpecs, baseSpecs)
			baseSwapSpecs[i0].fromEdges = nil
			baseSwapSpecs[i1].fromEdges = nil
			repointSpecs[i0].fromEdges = nil
			repointSpecs[i1].fromEdges = nil
			baseSwapSpecs[i0].loaderTarget = "./other"
			baseSwapSpecs[i1].loaderTarget = "./lib"
			repointSpecs[i0].loaderTarget = "./lib"
			repointSpecs[i1].loaderTarget = "./other"
			repointSpecs[i0].extraInv = true
			repointSpecs[i1].extraInv = true
			swapBase := buildProj(t, baseSwapSpecs, -1)
			swapHead := buildProj(t, repointSpecs, -1)
			ch := detectModelChanges(&swapBase, &swapHead, nil, "")
			for _, idx := range []int{i0, i1} {
				want := fmt.Sprintf("S%d", idx)
				found := false
				for _, mc := range ch {
					if mc.Kind == "modified" && mc.QualifiedName == want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("iter %d: opposing loader swap + invariant addition missed modified %s, got %+v", iter, want, ch)
				}
			}
		} else {
			idx := loaderIdxs[rng.IntN(len(loaderIdxs))]
			baseOneSpecs := make([]specCfg, n)
			copy(baseOneSpecs, baseSpecs)
			baseOneSpecs[idx].fromEdges = nil
			repointSpecs[idx].fromEdges = nil
			if repointSpecs[idx].loaderTarget == "./lib" {
				repointSpecs[idx].loaderTarget = "./other"
			} else {
				repointSpecs[idx].loaderTarget = "./lib"
			}
			repointSpecs[idx].extraInv = true
			oneBase := buildProj(t, baseOneSpecs, -1)
			repointHead := buildProj(t, repointSpecs, -1)
			ch := detectModelChanges(&oneBase, &repointHead, nil, "")
			want := fmt.Sprintf("S%d", idx)
			found := false
			for _, mc := range ch {
				if mc.Kind == "modified" && mc.QualifiedName == want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("iter %d: loader repoint + invariant addition missed modified %s, got %+v", iter, want, ch)
			}
		}
	}

	t.Logf("randomized property test (%d seeded multi-file projects): 0 hidden loader edits, 0 invariant-only false positives, 0 spurious existing-module modifications", iterations)
}
