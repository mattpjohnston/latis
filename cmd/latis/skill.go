package main

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/output"
	"github.com/mattpjohnston/latis/skills"
)

func runSkill(args []string) (int, error) {
	// ReadDir returns sorted names. Only these names can reach ReadFile.
	entries, err := skills.FS.ReadDir(".")
	if err != nil {
		return 1, err
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			names = append(names, entry.Name())
		}
	}

	if len(args) == 1 && isHelpArg(args[0]) {
		fmt.Println("Usage: latis skill [list] [--json]\n       latis skill <name>\n\nList embedded skills or print a skill's SKILL.md verbatim.")
		fmt.Println(output.WrapText(strings.Join(names, ", "), output.TextWidth, "Skills: ", "  "))
		return 0, nil
	}
	if len(args) == 1 && slices.Contains(names, args[0]) {
		data, err := skills.FS.ReadFile(args[0] + "/SKILL.md")
		if err != nil {
			return 1, err
		}
		_, err = os.Stdout.Write(data)
		return 0, err
	}

	jsonList := slices.Equal(args, []string{"--json"}) ||
		slices.Equal(args, []string{"list", "--json"}) ||
		slices.Equal(args, []string{"--json", "list"})
	if !jsonList && len(args) != 0 && !slices.Equal(args, []string{"list"}) {
		return 2, fmt.Errorf("unknown skill or invalid arguments %q. Valid skills: %s (run 'latis help skill')", args, strings.Join(names, ", "))
	}

	type skillInfo struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	var list []skillInfo
	for _, name := range names {
		data, err := skills.FS.ReadFile(name + "/SKILL.md")
		if err != nil {
			return 1, err
		}
		// The embedded frontmatter uses single-line descriptions.
		header, _, _ := strings.Cut(string(data), "\n---")
		_, raw, _ := strings.Cut(header, "\ndescription:")
		line, _, _ := strings.Cut(raw, "\n")
		desc := strings.Trim(strings.TrimSpace(line), `"'`)
		if desc == "" {
			return 1, fmt.Errorf("missing description for embedded skill %q", name)
		}
		list = append(list, skillInfo{name, desc})
	}
	if jsonList {
		writeJSON(list)
	} else {
		for _, item := range list {
			fmt.Println(item.Name)
			fmt.Println(output.WrapText(item.Description, output.TextWidth, "  ", "  "))
		}
	}
	return 0, nil
}
