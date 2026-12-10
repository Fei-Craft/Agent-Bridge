package embedassets

import (
	"embed"
	"io/fs"
)

//go:embed agents.toml
var AgentsTOML []byte

//go:embed ORCHESTRATION.md
var OrchestrationMD []byte

//go:embed ORCHESTRATION.zh-CN.md
var OrchestrationZHMD []byte

//go:embed share/ui/*
var uiFS embed.FS

//go:embed skills/*
var skillsFS embed.FS

// UI returns the embedded share/ui filesystem rooted at index.html/app.js/style.css.
func UI() fs.FS {
	sub, err := fs.Sub(uiFS, "share/ui")
	if err != nil {
		panic(err)
	}
	return sub
}

// Skills returns the embedded skills filesystem rooted at agent-bridge/SKILL.md etc.
func Skills() fs.FS {
	sub, err := fs.Sub(skillsFS, "skills")
	if err != nil {
		panic(err)
	}
	return sub
}

// CoordinatorSkill returns the embedded agent-bridge coordinator SKILL.md bytes.
func CoordinatorSkill() ([]byte, error) {
	return skillsFS.ReadFile("skills/agent-bridge/SKILL.md")
}
