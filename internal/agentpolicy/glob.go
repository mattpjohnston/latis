package agentpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sentinel errors returned by path normalization and glob validation.
var (
	ErrUnsupportedGlob = errors.New("unsupported glob syntax")
	ErrUnsafePath      = errors.New("unsafe repository relative path")
)

var (
	errGlobSolverBudget   = errors.New("glob containment solver state budget exceeded")
	errGlobWitnessInvalid = errors.New("glob containment witness failed path normalization")
)

const (
	maxGlobDFAStates    = 4096
	maxGlobAlphabetSyms = 1024
	maxGlobNFABudget    = 1_000_000
)

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIAlphaRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func hasControlOrNUL(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validateBasePOSIXRel(raw string) error {
	if !utf8.ValidString(raw) {
		return fmt.Errorf("%w: invalid UTF-8 in %q", ErrUnsafePath, raw)
	}
	if raw == "" || strings.TrimSpace(raw) == "" {
		return fmt.Errorf("%w: empty path", ErrUnsafePath)
	}
	if strings.TrimSpace(raw) != raw {
		return fmt.Errorf("%w: leading or trailing whitespace in %q", ErrUnsafePath, raw)
	}
	if hasControlOrNUL(raw) {
		return fmt.Errorf("%w: control character or NUL byte in %q", ErrUnsafePath, raw)
	}
	if strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return fmt.Errorf("%w: leading or trailing slash in %q", ErrUnsafePath, raw)
	}
	if strings.ContainsRune(raw, '\\') {
		return fmt.Errorf("%w: backslash in %q", ErrUnsafePath, raw)
	}
	if len(raw) >= 2 && isASCIIAlphaByte(raw[0]) && raw[1] == ':' {
		return fmt.Errorf("%w: drive prefix in %q", ErrUnsafePath, raw)
	}
	segs := strings.Split(raw, "/")
	for i, seg := range segs {
		if seg == "" {
			return fmt.Errorf("%w: empty path segment in %q", ErrUnsafePath, raw)
		}
		if seg == "." || seg == ".." {
			return fmt.Errorf("%w: traversal segment %q in %q", ErrUnsafePath, seg, raw)
		}
		if i == 0 && seg == ".git" {
			return fmt.Errorf("%w: .git path is forbidden (%q)", ErrUnsafePath, raw)
		}
	}
	return nil
}

// NormalizeRelPath validates and returns a clean, case-sensitive POSIX repository-relative path.
// It rejects empty paths, leading or trailing whitespace, NUL or control characters,
// leading or trailing slashes, backslashes, Windows drive prefixes, "." or ".." segments,
// empty segments, and ".git" or ".git/...".
func NormalizeRelPath(raw string) (string, error) {
	if err := validateBasePOSIXRel(raw); err != nil {
		return "", err
	}
	return raw, nil
}

// ValidateGlobSyntax validates that glob belongs to the decidable POSIX write-scope fragment:
// exact POSIX segments, single-segment "*", and whole-segment "**".
// Unsafe path forms fail with ErrUnsafePath; unsupported wildcard constructs fail with ErrUnsupportedGlob.
func ValidateGlobSyntax(glob string) error {
	if err := validateBasePOSIXRel(glob); err != nil {
		return err
	}
	for i := range len(glob) {
		switch glob[i] {
		case '?', '[', ']', '{', '}':
			return fmt.Errorf("%w: metacharacter %q in %q", ErrUnsupportedGlob, string(glob[i]), glob)
		}
	}
	for _, seg := range strings.Split(glob, "/") {
		if strings.Contains(seg, "**") && seg != "**" {
			return fmt.Errorf("%w: partial doublestar segment %q in %q", ErrUnsupportedGlob, seg, glob)
		}
	}
	return nil
}

// MatchGlob reports whether relPath matches pattern under case-sensitive POSIX glob semantics.
// Non-trailing "**" segments match zero or more path segments; trailing "**" matches one or
// more segments under the preceding directory.
func MatchGlob(pattern, relPath string) (bool, error) {
	if err := ValidateGlobSyntax(pattern); err != nil {
		return false, err
	}
	normPath, err := NormalizeRelPath(relPath)
	if err != nil {
		return false, err
	}
	return matchSegments(strings.Split(pattern, "/"), strings.Split(normPath, "/")), nil
}

func matchSegments(patSegs, pathSegs []string) bool {
	m := len(patSegs)
	n := len(pathSegs)
	dp := make([]bool, n+1)
	dp[0] = true

	for i := range m {
		next := make([]bool, n+1)
		if patSegs[i] == "**" {
			if i < m-1 {
				reachable := false
				for j := 0; j <= n; j++ {
					if dp[j] {
						reachable = true
					}
					next[j] = reachable
				}
			} else {
				reachable := false
				for j := range n {
					if dp[j] {
						reachable = true
					}
					next[j+1] = reachable
				}
			}
		} else {
			for j := range n {
				if dp[j] && matchSingleSegment(patSegs[i], pathSegs[j]) {
					next[j+1] = true
				}
			}
		}
		dp = next
	}
	return dp[n]
}

func matchSingleSegment(pat, seg string) bool {
	pi, si := 0, 0
	starIdx := -1
	matchIdx := 0
	for si < len(seg) {
		switch {
		case pi < len(pat) && pat[pi] == seg[si]:
			pi++
			si++
		case pi < len(pat) && pat[pi] == '*':
			starIdx = pi
			matchIdx = si
			pi++
		case starIdx != -1:
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		default:
			return false
		}
	}
	for pi < len(pat) && pat[pi] == '*' {
		pi++
	}
	return pi == len(pat)
}

// sampleValidPathForGlobs constructs a deterministic valid POSIX path matched by at least
// one glob in globs in O(len(glob)) time without running DFA determinization.
func sampleValidPathForGlobs(globs []string) (string, bool) {
	for _, g := range globs {
		if candidate, ok := sampleValidPathForGlob(g); ok {
			return candidate, true
		}
	}
	return "", false
}

func sampleValidPathForGlob(glob string) (string, bool) {
	segs := strings.Split(glob, "/")
	for _, filler := range []string{"a", "0", "x", "ab"} {
		out := make([]string, len(segs))
		for i, seg := range segs {
			switch {
			case seg == "**":
				out[i] = filler
			case strings.ContainsRune(seg, '*'):
				out[i] = strings.ReplaceAll(seg, "*", filler)
			default:
				out[i] = seg
			}
		}
		cand := strings.Join(out, "/")
		if _, err := NormalizeRelPath(cand); err != nil {
			continue
		}
		matched, err := MatchGlob(glob, cand)
		if err == nil && matched {
			return cand, true
		}
	}
	return "", false
}

// --- Pure-Go bounded NFA -> DFA regular-language glob containment engine ---

type globSym struct {
	rep     rune
	isSlash bool
	isAlpha bool
	isSpace bool
	isLit   bool
	litRune rune
}

type globAlphabet struct {
	syms          []globSym
	slashIdx      int
	otherAlphaIdx int
	otherNonIdx   int
	runeToSym     map[rune]int
}

func buildGlobAlphabet(baseGlobs, headGlobs []string) (globAlphabet, error) {
	// Always isolate '.', 'g', 'i', 't', ':' so the valid-path DFA excludes ".", "..", ".git", ".git/...", and drive prefixes.
	isLit := map[rune]bool{
		'.': true,
		'g': true,
		'i': true,
		't': true,
		':': true,
	}

	collect := func(globs []string) error {
		for _, g := range globs {
			for _, r := range g {
				if r == '*' || r == '/' {
					continue
				}
				if !isLit[r] {
					if len(isLit) >= maxGlobAlphabetSyms {
						return errGlobSolverBudget
					}
					isLit[r] = true
				}
			}
		}
		return nil
	}
	if err := collect(baseGlobs); err != nil {
		return globAlphabet{}, err
	}
	if err := collect(headGlobs); err != nil {
		return globAlphabet{}, err
	}

	var alpha globAlphabet
	alpha.otherAlphaIdx = -1
	alpha.otherNonIdx = -1
	alpha.syms = make([]globSym, 0, len(isLit)+3)

	// 1. Prefer an unused ASCII letter first so BFS yields minimal human-readable witnesses like "a".
	if rep, ok := pickUnusedASCIIAlpha(isLit); ok {
		alpha.otherAlphaIdx = len(alpha.syms)
		alpha.syms = append(alpha.syms, globSym{
			rep:     rep,
			isAlpha: true,
		})
	}

	// 2. Lowercase ASCII literals in lexicographic order.
	for r := 'a'; r <= 'z'; r++ {
		if isLit[r] {
			alpha.syms = append(alpha.syms, globSym{
				rep:     r,
				isAlpha: true,
				isLit:   true,
				litRune: r,
			})
		}
	}

	// 3. Unused non-alpha printable non-space non-control representative for remaining segment runes.
	if rep, ok := pickUnusedNonAlphaRune(isLit); ok {
		alpha.otherNonIdx = len(alpha.syms)
		alpha.syms = append(alpha.syms, globSym{
			rep: rep,
		})
	}

	// 4. All remaining literal runes in code-point order (excluding lowercase a-z and '/').
	rem := make([]rune, 0, len(isLit))
	for r := range isLit {
		if r == '/' || (r >= 'a' && r <= 'z') {
			continue
		}
		rem = append(rem, r)
	}
	slices.Sort(rem)
	for _, r := range rem {
		alpha.syms = append(alpha.syms, globSym{
			rep:     r,
			isAlpha: isASCIIAlphaRune(r),
			isSpace: unicode.IsSpace(r),
			isLit:   true,
			litRune: r,
		})
	}

	// 5. '/' last so single-segment witnesses are preferred over multi-segment ones.
	alpha.slashIdx = len(alpha.syms)
	alpha.syms = append(alpha.syms, globSym{
		rep:     '/',
		isSlash: true,
		isLit:   true,
		litRune: '/',
	})

	if len(alpha.syms) > maxGlobAlphabetSyms {
		return globAlphabet{}, errGlobSolverBudget
	}

	alpha.runeToSym = make(map[rune]int, len(alpha.syms))
	for idx, sym := range alpha.syms {
		if sym.isLit {
			alpha.runeToSym[sym.litRune] = idx
		}
	}
	return alpha, nil
}

func (a *globAlphabet) symForRune(r rune) int {
	if idx, ok := a.runeToSym[r]; ok {
		return idx
	}
	if isASCIIAlphaRune(r) && a.otherAlphaIdx >= 0 {
		return a.otherAlphaIdx
	}
	return a.otherNonIdx
}

func pickUnusedASCIIAlpha(isLit map[rune]bool) (rune, bool) {
	for r := 'a'; r <= 'z'; r++ {
		if !isLit[r] {
			return r, true
		}
	}
	for r := 'A'; r <= 'Z'; r++ {
		if !isLit[r] {
			return r, true
		}
	}
	return 0, false
}

func pickUnusedNonAlphaRune(isLit map[rune]bool) (rune, bool) {
	for _, r := range "0123456789_-+=@~" {
		if !isLit[r] {
			return r, true
		}
	}
	for r := rune(0x21); r <= 0x7e; r++ {
		if r == '/' || r == '\\' || r == ':' || r == '*' || isASCIIAlphaRune(r) {
			continue
		}
		if !isLit[r] && !unicode.IsControl(r) && !unicode.IsSpace(r) {
			return r, true
		}
	}
	for r := rune(0x00A1); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) || unicode.IsControl(r) || unicode.IsSpace(r) {
			continue
		}
		if !isLit[r] {
			return r, true
		}
	}
	return 0, false
}

type globNFAState struct {
	accept     bool
	eps        []int
	trans      map[int][]int
	nonSlashTo []int
}

type globNFA struct {
	numSyms  int
	slashIdx int
	start    int
	states   []globNFAState
}

func newGlobNFA(numSyms, slashIdx int) *globNFA {
	n := &globNFA{numSyms: numSyms, slashIdx: slashIdx}
	n.start = n.addState(false)
	return n
}

func (n *globNFA) addState(accept bool) int {
	id := len(n.states)
	n.states = append(n.states, globNFAState{accept: accept})
	return id
}

func (n *globNFA) addEps(from, to int) {
	n.states[from].eps = append(n.states[from].eps, to)
}

func (n *globNFA) addTrans(from, sym, to int) {
	st := &n.states[from]
	if st.trans == nil {
		st.trans = make(map[int][]int, 1)
	}
	st.trans[sym] = append(st.trans[sym], to)
}

func (n *globNFA) addNonSlashTrans(from, to int) {
	n.states[from].nonSlashTo = append(n.states[from].nonSlashTo, to)
}

func estimateGlobsNFAStates(globs []string) int {
	states := 1
	for _, g := range globs {
		states++
		segs := strings.Split(g, "/")
		for i, seg := range segs {
			if seg == "**" {
				if i == len(segs)-1 {
					states++
				} else {
					states += 2
				}
				continue
			}
			for _, r := range seg {
				if r != '*' {
					states++
				}
			}
			if i < len(segs)-1 {
				states++
			}
		}
	}
	return states
}

func compileGlobsNFA(globs []string, alpha *globAlphabet) *globNFA {
	nfa := newGlobNFA(len(alpha.syms), alpha.slashIdx)
	for _, g := range globs {
		patStart := nfa.addState(false)
		nfa.addEps(nfa.start, patStart)
		compileSingleGlobIntoNFA(nfa, patStart, strings.Split(g, "/"), alpha)
	}
	return nfa
}

func compileSingleGlobIntoNFA(nfa *globNFA, start int, segs []string, alpha *globAlphabet) {
	cur := start
	for i, seg := range segs {
		isLast := i == len(segs)-1
		if seg == "**" {
			if isLast {
				inSeg := nfa.addState(true)
				nfa.addNonSlashTrans(cur, inSeg)
				nfa.addNonSlashTrans(inSeg, inSeg)
				nfa.addTrans(inSeg, alpha.slashIdx, cur)
				return
			}
			nextSeg := nfa.addState(false)
			inSeg := nfa.addState(false)
			nfa.addEps(cur, nextSeg)
			nfa.addNonSlashTrans(cur, inSeg)
			nfa.addNonSlashTrans(inSeg, inSeg)
			nfa.addTrans(inSeg, alpha.slashIdx, cur)
			cur = nextSeg
			continue
		}

		q := cur
		for _, r := range seg {
			if r == '*' {
				nfa.addNonSlashTrans(q, q)
				continue
			}
			nextQ := nfa.addState(false)
			sym := alpha.symForRune(r)
			nfa.addTrans(q, sym, nextQ)
			q = nextQ
		}
		if isLast {
			nfa.states[q].accept = true
		} else {
			nextSeg := nfa.addState(false)
			nfa.addTrans(q, alpha.slashIdx, nextSeg)
			cur = nextSeg
		}
	}
}

type globDFA struct {
	numSyms int
	start   int
	accept  []bool
	trans   [][]int // trans[state][sym] = nextState or -1 for dead sink
}

func determinizeGlobNFA(nfa *globNFA, maxStates int) (*globDFA, error) {
	numNFA := len(nfa.states)
	words := (numNFA + 63) / 64

	epsClosure := func(seed []uint64) ([]uint64, bool) {
		out := slices.Clone(seed)
		stack := make([]int, 0, 16)
		accept := false
		for w, curBitsWord := range out {
			for curBitsWord != 0 {
				tz := bits.TrailingZeros64(curBitsWord)
				st := w*64 + tz
				stack = append(stack, st)
				if nfa.states[st].accept {
					accept = true
				}
				curBitsWord &= curBitsWord - 1
			}
		}
		for len(stack) > 0 {
			cur := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			for _, nxt := range nfa.states[cur].eps {
				w := nxt / 64
				mask := uint64(1) << uint(nxt%64) //nolint:gosec // nxt is a non-negative slice index
				if out[w]&mask == 0 {
					out[w] |= mask
					if nfa.states[nxt].accept {
						accept = true
					}
					stack = append(stack, nxt)
				}
			}
		}
		return out, accept
	}

	keyOf := func(bits []uint64) string {
		buf := make([]byte, len(bits)*8)
		for i, w := range bits {
			binary.LittleEndian.PutUint64(buf[i*8:], w)
		}
		return string(buf)
	}

	isEmpty := func(bits []uint64) bool {
		for _, w := range bits {
			if w != 0 {
				return false
			}
		}
		return true
	}

	initSeed := make([]uint64, words)
	initSeed[nfa.start/64] |= uint64(1) << uint(nfa.start%64) //nolint:gosec // nfa.start is non-negative
	startSet, startAccept := epsClosure(initSeed)

	dfa := &globDFA{
		numSyms: nfa.numSyms,
		start:   0,
		accept:  []bool{startAccept},
		trans:   [][]int{make([]int, nfa.numSyms)},
	}
	for s := range nfa.numSyms {
		dfa.trans[0][s] = -1
	}

	stateSets := [][]uint64{startSet}
	seen := map[string]int{keyOf(startSet): 0}
	queue := []int{0}

	for len(queue) > 0 {
		curID := queue[0]
		queue = queue[1:]
		curBits := stateSets[curID]

		for sym := range nfa.numSyms {
			nextSeed := make([]uint64, words)
			hasAny := false
			for w, curBitsWord := range curBits {
				for curBitsWord != 0 {
					tz := bits.TrailingZeros64(curBitsWord)
					st := w*64 + tz
					curBitsWord &= curBitsWord - 1
					stObj := &nfa.states[st]
					if stObj.trans != nil {
						for _, dst := range stObj.trans[sym] {
							nextSeed[dst/64] |= uint64(1) << uint(dst%64) //nolint:gosec // dst is a non-negative slice index
							hasAny = true
						}
					}
					if sym != nfa.slashIdx {
						for _, dst := range stObj.nonSlashTo {
							nextSeed[dst/64] |= uint64(1) << uint(dst%64) //nolint:gosec // dst is a non-negative slice index
							hasAny = true
						}
					}
				}
			}
			if !hasAny {
				continue
			}
			closed, acc := epsClosure(nextSeed)
			if isEmpty(closed) {
				continue
			}
			k := keyOf(closed)
			dstID, exists := seen[k]
			if !exists {
				if len(stateSets) >= maxStates {
					return nil, errGlobSolverBudget
				}
				dstID = len(stateSets)
				seen[k] = dstID
				stateSets = append(stateSets, closed)
				dfa.accept = append(dfa.accept, acc)
				row := make([]int, nfa.numSyms)
				for s := range nfa.numSyms {
					row[s] = -1
				}
				dfa.trans = append(dfa.trans, row)
				queue = append(queue, dstID)
			}
			dfa.trans[curID][sym] = dstID
		}
	}

	return dfa, nil
}

// validPathState tracks exact NormalizeRelPath constraints in a 15-state DFA.
type validPathState uint8

const (
	vStart validPathState = iota
	vFirstDot
	vFirstDotDot
	vFirstDotG
	vFirstDotGi
	vFirstDotGit
	vFirstLetter
	vFirstOK
	vFirstOKSpace
	vAfterSlash
	vSegDot
	vSegDotDot
	vSegOK
	vSegOKSpace
	vDead
)

func (v validPathState) accepts() bool {
	switch v {
	case vFirstDotG, vFirstDotGi, vFirstLetter, vFirstOK, vSegOK:
		return true
	case vStart, vFirstDot, vFirstDotDot, vFirstDotGit, vFirstOKSpace,
		vAfterSlash, vSegDot, vSegDotDot, vSegOKSpace, vDead:
		return false
	default:
		return false
	}
}

func stepValidPathState(st validPathState, sym globSym) validPathState {
	if st == vDead {
		return vDead
	}
	if sym.isSlash {
		switch st {
		case vFirstDotG, vFirstDotGi, vFirstLetter, vFirstOK, vFirstOKSpace, vSegOK, vSegOKSpace:
			return vAfterSlash
		case vStart, vFirstDot, vFirstDotDot, vFirstDotGit, vAfterSlash, vSegDot, vSegDotDot, vDead:
			return vDead
		default:
			return vDead
		}
	}

	isDot := sym.isLit && sym.litRune == '.'
	isG := sym.isLit && sym.litRune == 'g'
	isI := sym.isLit && sym.litRune == 'i'
	isT := sym.isLit && sym.litRune == 't'
	isColon := sym.isLit && sym.litRune == ':'

	switch st {
	case vStart:
		switch {
		case sym.isSpace:
			return vDead
		case isDot:
			return vFirstDot
		case sym.isAlpha:
			return vFirstLetter
		default:
			return vFirstOK
		}
	case vFirstDot:
		switch {
		case isDot:
			return vFirstDotDot
		case isG:
			return vFirstDotG
		case sym.isSpace:
			return vFirstOKSpace
		default:
			return vFirstOK
		}
	case vFirstDotDot:
		if sym.isSpace {
			return vFirstOKSpace
		}
		return vFirstOK
	case vFirstDotG:
		switch {
		case isI:
			return vFirstDotGi
		case sym.isSpace:
			return vFirstOKSpace
		default:
			return vFirstOK
		}
	case vFirstDotGi:
		switch {
		case isT:
			return vFirstDotGit
		case sym.isSpace:
			return vFirstOKSpace
		default:
			return vFirstOK
		}
	case vFirstDotGit:
		if sym.isSpace {
			return vFirstOKSpace
		}
		return vFirstOK
	case vFirstLetter:
		switch {
		case isColon:
			return vDead
		case sym.isSpace:
			return vFirstOKSpace
		default:
			return vFirstOK
		}
	case vFirstOK, vFirstOKSpace:
		if sym.isSpace {
			return vFirstOKSpace
		}
		return vFirstOK
	case vAfterSlash:
		switch {
		case isDot:
			return vSegDot
		case sym.isSpace:
			return vSegOKSpace
		default:
			return vSegOK
		}
	case vSegDot:
		switch {
		case isDot:
			return vSegDotDot
		case sym.isSpace:
			return vSegOKSpace
		default:
			return vSegOK
		}
	case vSegDotDot, vSegOK, vSegOKSpace:
		if sym.isSpace {
			return vSegOKSpace
		}
		return vSegOK
	case vDead:
		return vDead
	default:
		return vDead
	}
}

// checkGlobContainment checks whether every valid POSIX repo-relative path matched by
// headGlobs is also matched by baseGlobs (W_H ⊆ W_B). When containment fails, it returns
// the shortest valid repo-relative counterexample witness accepted by NormalizeRelPath.
func checkGlobContainment(baseGlobs, headGlobs []string) (bool, string, error) {
	headSet := canonicalSortedSet(headGlobs)
	if len(headSet) == 0 {
		return true, "", nil
	}
	baseSet := canonicalSortedSet(baseGlobs)
	if slices.Equal(baseSet, headSet) {
		return true, "", nil
	}

	for _, g := range baseSet {
		if err := ValidateGlobSyntax(g); err != nil {
			return false, "", err
		}
	}
	for _, g := range headSet {
		if err := ValidateGlobSyntax(g); err != nil {
			return false, "", err
		}
	}

	alpha, alphaErr := buildGlobAlphabet(baseSet, headSet)
	if alphaErr != nil {
		return false, "", alphaErr
	}
	numSyms := len(alpha.syms)
	if numSyms > 0 {
		maxStates := maxGlobNFABudget / numSyms
		if estimateGlobsNFAStates(headSet) > maxStates || estimateGlobsNFAStates(baseSet) > maxStates {
			return false, "", errGlobSolverBudget
		}
	}
	headDFA, err := determinizeGlobNFA(compileGlobsNFA(headSet, &alpha), maxGlobDFAStates)
	if err != nil {
		return false, "", err
	}
	var baseDFA *globDFA
	if len(baseSet) > 0 {
		var baseErr error
		baseDFA, baseErr = determinizeGlobNFA(compileGlobsNFA(baseSet, &alpha), maxGlobDFAStates)
		if baseErr != nil {
			return false, "", baseErr
		}
	}

	type prodKey struct {
		h int
		b int
		v validPathState
	}
	type bfsNode struct {
		key    prodKey
		parent int
		rep    rune
	}

	startB := -1
	if baseDFA != nil {
		startB = baseDFA.start
	}
	startKey := prodKey{h: headDFA.start, b: startB, v: vStart}
	nodes := []bfsNode{{key: startKey, parent: -1}}
	visited := map[prodKey]bool{startKey: true}

	reconstruct := func(nodeIdx int) string {
		var rev []rune
		for cur := nodeIdx; cur > 0; cur = nodes[cur].parent {
			rev = append(rev, nodes[cur].rep)
		}
		slices.Reverse(rev)
		return string(rev)
	}

	var droppedWitnessErr error
	for head := 0; head < len(nodes); head++ {
		cur := nodes[head]
		for symIdx, sym := range alpha.syms {
			nextH := headDFA.trans[cur.key.h][symIdx]
			if nextH < 0 {
				continue
			}
			nextV := stepValidPathState(cur.key.v, sym)
			if nextV == vDead {
				continue
			}
			nextB := -1
			if cur.key.b >= 0 && baseDFA != nil {
				nextB = baseDFA.trans[cur.key.b][symIdx]
			}
			nextKey := prodKey{h: nextH, b: nextB, v: nextV}
			if visited[nextKey] {
				continue
			}
			if len(visited) >= maxGlobDFAStates {
				return false, "", errGlobSolverBudget
			}
			visited[nextKey] = true
			idx := len(nodes)
			nodes = append(nodes, bfsNode{
				key:    nextKey,
				parent: head,
				rep:    sym.rep,
			})

			bAccept := nextB >= 0 && baseDFA != nil && baseDFA.accept[nextB]
			if headDFA.accept[nextH] && nextV.accepts() && !bAccept {
				witness := reconstruct(idx)
				if _, normErr := NormalizeRelPath(witness); normErr == nil {
					return false, witness, nil
				} else if droppedWitnessErr == nil {
					droppedWitnessErr = normErr
				}
			}
		}
	}

	if droppedWitnessErr != nil {
		return false, "", fmt.Errorf("%w: %w", errGlobWitnessInvalid, droppedWitnessErr)
	}

	return true, "", nil
}
