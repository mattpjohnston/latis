package skills

import "embed"

// FS embeds the canonical agentskills.io SKILL.md packages into the latis binary
// so `latis init` works offline from a single static executable.
//
//go:embed pqc-audit/SKILL.md pqc-review/SKILL.md pqc-remediate/SKILL.md hardening-remediate/SKILL.md agent-sec-remediate/SKILL.md supply-chain-remediate/SKILL.md
var FS embed.FS
