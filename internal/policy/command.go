package policy

import (
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

// DiffCommand formats a rerun with the selected range and non-default policy options.
func DiffCommand(repo, pol string, pack model.PackID, gitRange string) string {
	target := "."
	if strings.TrimSpace(repo) != "" {
		if repo == "help" || strings.HasPrefix(repo, "-") {
			repo = "./" + repo
		}
		target = model.ShellArg(repo)
	}
	parts := []string{"latis", "diff", target}
	if trimmedRange := strings.TrimSpace(gitRange); trimmedRange != "" && trimmedRange != "main..HEAD" {
		parts = append(parts, "--range", model.ShellArg(trimmedRange))
	}
	if pol != "" && pol != string(ProfileNSAHybrid2026) {
		parts = append(parts, "--policy", model.ShellArg(pol))
	}
	if pack == model.PackHardening || pack == model.PackAgentSec || pack == model.PackSupplyChain || pack == model.PackAll {
		parts = append(parts, "--pack", string(pack))
	}
	return strings.Join(parts, " ")
}
