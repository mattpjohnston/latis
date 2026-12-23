package fleet_test

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"testing/quick"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/policy"
)

const repoIDAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"

func TestPropertyValidateRepoID(t *testing.T) {
	t.Parallel()
	t.Run("valid_non_traversal_slugs_always_accepted", func(t *testing.T) {
		prop := func(raw []byte) bool {
			if len(raw) == 0 {
				raw = []byte{0}
			}
			length := (len(raw) % 32) + 1
			var b strings.Builder
			b.Grow(length)
			prevDot := false
			for i := 0; i < length; i++ {
				ch := repoIDAlphabet[int(raw[i%len(raw)])%len(repoIDAlphabet)]
				if ch == '.' && prevDot {
					ch = '_'
				}
				prevDot = ch == '.'
				b.WriteByte(ch)
			}
			slug := b.String()
			if slug == "." {
				slug = "a"
			}
			return fleet.ValidateRepoID(slug) == nil
		}

		cfg := &quick.Config{
			MaxCount: 500,
			Rand:     rand.New(rand.NewSource(2026301)),
		}
		if err := quick.Check(prop, cfg); err != nil {
			t.Fatalf("valid slug rejected by ValidateRepoID: %v", err)
		}
	})

	t.Run("disallowed_separators_traversal_nul_and_whitespace_always_rejected", func(t *testing.T) {
		badTokens := []string{"/", "\\", "..", "\x00"}
		wsTokens := []string{" ", "\t", "\n", "\r"}

		prop := func(prefix, suffix string, kind uint8) bool {
			var candidate string
			switch kind % 7 {
			case 0, 1, 2, 3:
				candidate = prefix + badTokens[int(kind%4)] + suffix
			case 4:
				candidate = wsTokens[len(prefix)%len(wsTokens)] + "valid-slug"
			case 5:
				candidate = "valid-slug" + wsTokens[len(suffix)%len(wsTokens)]
			default:
				if len(prefix)%2 == 0 {
					candidate = ""
				} else {
					candidate = "."
				}
			}
			return fleet.ValidateRepoID(candidate) != nil
		}

		cfg := &quick.Config{
			MaxCount: 500,
			Rand:     rand.New(rand.NewSource(2026302)),
		}
		if err := quick.Check(prop, cfg); err != nil {
			t.Fatalf("disallowed repo ID accepted by ValidateRepoID: %v", err)
		}
	})

	t.Run("exact_characterization_on_arbitrary_strings", func(t *testing.T) {
		wantValid := func(s string) bool {
			trimmed := strings.TrimSpace(s)
			if trimmed == "" || trimmed != s {
				return false
			}
			if trimmed == "." || trimmed == ".." || strings.Contains(trimmed, "..") {
				return false
			}
			for i := 0; i < len(trimmed); i++ {
				c := trimmed[i]
				ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'
				if !ok {
					return false
				}
			}
			return true
		}

		prop := func(s string) bool {
			return (fleet.ValidateRepoID(s) == nil) == wantValid(s)
		}

		cfg := &quick.Config{
			MaxCount: 500,
			Rand:     rand.New(rand.NewSource(2026303)),
		}
		if err := quick.Check(prop, cfg); err != nil {
			t.Fatalf("ValidateRepoID characterization mismatch: %v", err)
		}
	})
}

func TestPropertyUpsertPRIdempotency(t *testing.T) {
	t.Parallel()
	repos := []string{"repo-a", "repo-b", "repo-c"}
	steps := []string{"w1-runtime-floors", "w2-tls-proxy", "w2-ssh-kex"}
	statuses := []fleet.PRStatus{
		fleet.PRStatusLocalBranch,
		fleet.PRStatusOpened,
		fleet.PRStatusMerged,
		fleet.PRStatusClosed,
	}

	prop := func(ops []uint8) bool {
		ckpt := fleet.NewCheckpoint("prop-pr", string(policy.ProfileNSAHybrid2026), "/tmp/state", fleet.Budget{}, time.Unix(0, 0).UTC())
		openedModel := map[string]bool{}

		// Always exercise repeated PRStatusOpened on the same (repo, step) first.
		const targetRepo = "repo-a"
		const targetStep = "w2-tls-proxy"
		targetKey := fleet.PRKey(targetRepo, targetStep)
		for repeat := 0; repeat < 4; repeat++ {
			newlyOpened, err := ckpt.UpsertPR(fleet.TrackedPR{
				RepoID:     targetRepo,
				StepID:     targetStep,
				Wave:       2,
				Branch:     "pqc/" + targetStep,
				BaseBranch: "main",
				PRURL:      "https://github.com/example/fleet/pull/1",
				Status:     fleet.PRStatusOpened,
			})
			if err != nil {
				return false
			}
			wantNewly := repeat == 0
			if newlyOpened != wantNewly {
				return false
			}
			openedModel[targetKey] = true
			if ckpt.CountOpenedPRs() != len(openedModel) {
				return false
			}
		}

		// Now apply arbitrary state transitions and verify exact newlyOpened and CountOpenedPRs tracking.
		for i, op := range ops {
			repoID := repos[int(op)%len(repos)]
			stepID := steps[int(op/3)%len(steps)]
			status := statuses[int(op/9)%len(statuses)]
			key := fleet.PRKey(repoID, stepID)

			prURL := ""
			if status == fleet.PRStatusOpened {
				prURL = fmt.Sprintf("https://github.com/example/fleet/pull/%d", i+10)
			}
			newlyOpened, err := ckpt.UpsertPR(fleet.TrackedPR{
				RepoID:     repoID,
				StepID:     stepID,
				Wave:       2,
				Branch:     "pqc/" + stepID,
				BaseBranch: "main",
				PRURL:      prURL,
				Status:     status,
			})
			if err != nil {
				return false
			}

			wasOpened := openedModel[key]
			// Non-downgrade invariant: an already-opened PR is never silently downgraded to local_branch.
			effectiveStatus := status
			if wasOpened && status == fleet.PRStatusLocalBranch {
				effectiveStatus = fleet.PRStatusOpened
			}
			wantNewly := effectiveStatus == fleet.PRStatusOpened && !wasOpened
			if newlyOpened != wantNewly {
				return false
			}
			if effectiveStatus == fleet.PRStatusOpened {
				openedModel[key] = true
			} else {
				delete(openedModel, key)
			}
			if ckpt.PRs[key].Status != effectiveStatus {
				return false
			}

			if ckpt.CountOpenedPRs() != len(openedModel) {
				return false
			}
			if invErr := ckpt.ValidateInvariants(); invErr != nil {
				return false
			}
		}
		return true
	}

	cfg := &quick.Config{
		MaxCount: 400,
		Rand:     rand.New(rand.NewSource(2026310)),
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatalf("UpsertPR idempotency property violated: %v", err)
	}
}

func TestPropertyBudgetValidation(t *testing.T) {
	t.Parallel()
	prop := func(rawWave, rawRepos, rawSteps, rawOpenPRs int8) bool {
		// Narrow rawWave slightly to frequently exercise boundary values -2..5 as well as extremes.
		maxWave := int(rawWave)
		if rawWave%3 != 0 {
			maxWave = (int(rawWave) % 8) - 2
		}
		b := fleet.Budget{
			MaxWave:    maxWave,
			MaxRepos:   int(rawRepos),
			MaxSteps:   int(rawSteps),
			MaxOpenPRs: int(rawOpenPRs),
		}
		wantValid := b.MaxWave >= 0 && b.MaxWave <= 3 &&
			b.MaxRepos >= 0 && b.MaxSteps >= 0 && b.MaxOpenPRs >= 0
		return (b.Validate() == nil) == wantValid
	}

	cfg := &quick.Config{
		MaxCount: 1000,
		Rand:     rand.New(rand.NewSource(2026320)),
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatalf("Budget.Validate property violated: %v", err)
	}
}
