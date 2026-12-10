package acp

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
)

// ModeStrategy controls how a vendor's autonomous/bypass mode is enforced.
type ModeStrategy int

const (
	ModeNone ModeStrategy = iota
	ModeSetModeStrict     // session/set_mode (v1) or configOption "mode" (v2), fails on rejection (e.g. Kimi)
	ModeSetModeWarn       // session/set_mode (v1) or configOption "mode" (v2), warns on missing/rejection (e.g. Claude, Devin)
	ModeConfigOptionWarn  // session/set_config_option(ModeOptionID, ModeValue), warns on missing/rejection (e.g. ZCode, MiniMax)
)

// ModelStrategy controls how a vendor applies model selection.
type ModelStrategy int

const (
	ModelNone ModelStrategy = iota
	ModelConfigDirect
	ModelGrokSetModel // raw session/setModel -> session/set_model escape hatch
	ModelCursorParameterized
	ModelDshNativePair
	ModelZCodeBackslash
	ModelMiniMaxEncoded
)

// VendorProfile declaratively describes each ACP vendor's lifecycle, capabilities,
// mode switch, model codec, effort preference map, and revive method.
type VendorProfile struct {
	Name                string
	SupportsModelEffort bool
	UseConfigOptions    bool
	UseResumeOnV1       bool // In ACP v2 session/resume is always used; this controls v1 session/resume vs session/load.
	CapabilityMeta      map[string]any
	ModeStrategy        ModeStrategy
	ModeOptionID        string
	ModeValue           string
	ModelStrategy       ModelStrategy
	EffortOptionID      string
	EffortFallbackIDs   []string
	EffortPreference    map[string][]string
	WarnEffortIgnored   bool
	EffortIgnoredHint   string
}

var VendorProfiles = map[string]VendorProfile{
	"grok": {
		Name:                "grok",
		SupportsModelEffort: true,
		UseConfigOptions:    false,
		UseResumeOnV1:       false,
		ModelStrategy:       ModelGrokSetModel,
	},
	"kimi": {
		Name:                "kimi",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true,
		ModeStrategy:        ModeSetModeStrict,
		ModeOptionID:        "mode",
		ModeValue:           "yolo",
		ModelStrategy:       ModelConfigDirect,
		EffortOptionID:      "thinking",
		EffortPreference: map[string][]string{
			"off":    {"off", "false", "low", "on"},
			"low":    {"low", "on", "true", "medium", "high"},
			"medium": {"medium", "high", "on", "true", "low"},
			"high":   {"high", "on", "true", "max", "medium", "low"},
			"max":    {"max", "xhigh", "high", "on", "true"},
		},
	},
	"cursor": {
		Name:                "cursor",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       false,
		CapabilityMeta:      map[string]any{"parameterizedModelPicker": true},
		ModelStrategy:       ModelCursorParameterized,
		EffortPreference: map[string][]string{
			"off":    {"off", "none", "false", "minimal", "low"},
			"low":    {"low", "minimal", "true"},
			"medium": {"medium", "high", "low", "true"},
			"high":   {"high", "xhigh", "medium", "true"},
			"max":    {"max", "xhigh", "high", "true"},
		},
	},
	"dsh": {
		Name:                "dsh",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true, // Native `dsh --profile acp` uses session/resume.
		ModelStrategy:       ModelDshNativePair,
		EffortOptionID:      "reasoning_effort",
	},
	"claude": {
		Name:                "claude",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true,
		ModeStrategy:        ModeSetModeWarn,
		ModeOptionID:        "mode",
		ModeValue:           "bypassPermissions",
		ModelStrategy:       ModelConfigDirect,
		EffortOptionID:      "effort",
		EffortPreference: map[string][]string{
			"off":    {"default", "off", "false", "minimal", "low"},
			"low":    {"low", "default", "minimal", "true"},
			"medium": {"medium", "high", "low", "default", "true"},
			"high":   {"high", "xhigh", "max", "medium", "true"},
			"max":    {"max", "ultracode", "xhigh", "high", "medium", "true"},
		},
	},
	"opencode": {
		Name:                "opencode",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true,
		ModelStrategy:       ModelConfigDirect,
		EffortOptionID:      "effort",
		EffortPreference: map[string][]string{
			"off":    {"default", "off", "false", "minimal", "low"},
			"low":    {"low", "default", "minimal", "true"},
			"medium": {"medium", "high", "low", "default", "true"},
			"high":   {"high", "medium", "max", "default", "true"},
			"max":    {"max", "xhigh", "high", "medium", "true"},
		},
	},
	"devin": {
		Name:                "devin",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       false,
		ModeStrategy:        ModeSetModeWarn,
		ModeOptionID:        "mode",
		ModeValue:           "bypass",
		ModelStrategy:       ModelConfigDirect,
		WarnEffortIgnored:   true,
		EffortIgnoredHint:   "Pick a model id that carries the level instead (e.g. swe-1-7-medium, claude-opus-5-high)",
	},
	"zcode": {
		Name:                "zcode",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true,
		ModeStrategy:        ModeConfigOptionWarn,
		ModeOptionID:        "mode",
		ModeValue:           "yolo",
		ModelStrategy:       ModelZCodeBackslash,
		EffortOptionID:      "thought",
		EffortPreference: map[string][]string{
			"off":    {"off", "false", "nothink", "none", "disabled", "minimal", "low"},
			"low":    {"low", "minimal", "medium", "true"},
			"medium": {"medium", "high", "low", "true"},
			"high":   {"high", "max", "medium", "true"},
			"max":    {"max", "xhigh", "high", "true"},
		},
	},
	"minimax": {
		Name:                "minimax",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true,
		ModeStrategy:        ModeConfigOptionWarn,
		ModeOptionID:        "permissionMode",
		ModeValue:           "bypassPermissions",
		ModelStrategy:       ModelMiniMaxEncoded,
		EffortOptionID:      "thinkingEffort",
		EffortPreference: map[string][]string{
			"off":    {"default", "off", "false", "minimal", "low"},
			"low":    {"low", "minimal", "default", "true"},
			"medium": {"medium", "high", "low", "default", "true"},
			"high":   {"high", "xhigh", "max", "medium", "true"},
			"max":    {"max", "xhigh", "high", "true"},
		},
	},
	"codex": {
		Name:                "codex",
		SupportsModelEffort: true,
		UseConfigOptions:    true,
		UseResumeOnV1:       true,
		ModelStrategy:       ModelConfigDirect,
		EffortOptionID:      "reasoning_effort",
		EffortFallbackIDs:   []string{"effort", "thought", "thinking"},
		EffortPreference: map[string][]string{
			"off":    {"none", "off", "false", "minimal", "low", "default"},
			"low":    {"low", "minimal", "medium", "true"},
			"medium": {"medium", "high", "low", "true"},
			"high":   {"high", "xhigh", "max", "medium", "true"},
			"max":    {"xhigh", "max", "high", "true"},
		},
	},
}

// ProfileFor returns the declarative VendorProfile for agentName (or a generic default).
func ProfileFor(agentName string) VendorProfile {
	if p, ok := VendorProfiles[agentName]; ok {
		return p
	}
	return VendorProfile{
		Name:                agentName,
		SupportsModelEffort: false,
		UseConfigOptions:    true,
	}
}

// ResolvePreference picks the first preferred candidate present in offered.
func ResolvePreference(effort string, offered []string, prefs map[string][]string) string {
	if effort == "" || len(offered) == 0 {
		return ""
	}
	avail := make(map[string]bool, len(offered))
	for _, o := range offered {
		avail[o] = true
	}
	candidates := prefs[effort]
	if len(candidates) == 0 {
		candidates = []string{effort}
	}
	for _, c := range candidates {
		if avail[c] {
			return c
		}
	}
	// ACP v2 boolean effort/thinking option fallback ("false" for off, "true" otherwise).
	if isBoolOffered(offered) {
		if effort == "off" {
			return "false"
		}
		return "true"
	}
	return ""
}

// --- Grok CLI/meta helpers ---

func GrokSessionMeta(base map[string]any, modelID, effort string) map[string]any {
	meta := map[string]any{}
	for k, v := range base {
		meta[k] = v
	}
	if modelID != "" {
		meta["modelId"] = modelID
	}
	if mapped := model.GrokEffort(effort); mapped != "" {
		meta["reasoningEffort"] = mapped
	}
	return meta
}

func WithGrokCLISelection(cmd []string, modelID, effort string) []string {
	var extras []string
	if modelID != "" {
		extras = append(extras, "--model", modelID)
	}
	if mapped := model.GrokEffort(effort); mapped != "" {
		extras = append(extras, "--effort", mapped)
	}
	out := append([]string{}, cmd...)
	if len(extras) == 0 {
		return out
	}
	for _, tok := range []string{"stdio", "headless", "serve"} {
		for i, arg := range out {
			if arg == tok {
				res := make([]string, 0, len(out)+len(extras))
				res = append(res, out[:i]...)
				res = append(res, extras...)
				res = append(res, out[i:]...)
				return res
			}
		}
	}
	return append(out, extras...)
}

// --- Native DSH pair helpers ---

func dshNativePair(value string) (string, string, bool) {
	var arr []any
	if err := json.Unmarshal([]byte(value), &arr); err != nil || len(arr) != 2 {
		return "", "", false
	}
	return fmt.Sprint(arr[0]), fmt.Sprint(arr[1]), true
}

func DshNativeModelValue(requested string, configOptions []map[string]any) string {
	_, _, offered := ConfigOptionValues(configOptions, "model")
	var provider string
	hasProvider := false
	wanted := requested
	if strings.Contains(requested, "/") && !strings.HasPrefix(requested, "@") {
		provider, wanted, hasProvider = strings.Cut(requested, "/")
	}
	for _, val := range offered {
		p, m, ok := dshNativePair(val)
		if !ok {
			continue
		}
		if hasProvider {
			if p == provider && m == wanted {
				return val
			}
		} else if m == wanted {
			return val
		}
	}
	return ""
}

func dshNativeModelLabel(value string) string {
	if p, m, ok := dshNativePair(value); ok {
		return p + "/" + m
	}
	return ""
}

func dshNativeModelLabels(configOptions []map[string]any) []string {
	_, _, offered := ConfigOptionValues(configOptions, "model")
	out := make([]string, 0, len(offered))
	for _, v := range offered {
		if l := dshNativeModelLabel(v); l != "" {
			out = append(out, l)
		} else {
			out = append(out, v)
		}
	}
	return out
}

// --- Cursor parameterized model helpers ---

var cursorWordRe = regexp.MustCompile(`[a-z0-9]+`)

func WithCursorCLIModel(cmd []string, modelID string) ([]string, error) {
	out := append([]string{}, cmd...)
	if modelID == "" {
		return out, nil
	}
	for i, arg := range out {
		if arg == "acp" {
			res := make([]string, 0, len(out)+2)
			res = append(res, out[:i]...)
			res = append(res, "--model", modelID)
			res = append(res, out[i:]...)
			return res, nil
		}
	}
	return nil, fmt.Errorf("cursor model selection requires an 'acp' token in the configured command")
}

func CursorListModelsCommand(cmd []string) ([]string, error) {
	for i, arg := range cmd {
		if arg == "acp" {
			base := strings.ToLower(filepath.Base(cmd[0]))
			if base == "agent" || base == "agent.exe" {
				return append(append([]string{}, cmd[:i]...), "models"), nil
			}
			return append(append([]string{}, cmd[:i]...), "--list-models"), nil
		}
	}
	return nil, fmt.Errorf("cursor model discovery requires an 'acp' token in the configured command")
}

func ParseCursorModels(output string) map[string]string {
	models := map[string]string{}
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		m, label, ok := strings.Cut(trimmed, " - ")
		if ok && m != "" && label != "" && !strings.ContainsAny(m, " \t\r\n") {
			models[m] = label
		}
	}
	return models
}

func cursorWords(s string) []string {
	return cursorWordRe.FindAllString(strings.ToLower(s), -1)
}

func cursorHasPrefix(words, prefix []string) bool {
	if len(prefix) > len(words) {
		return false
	}
	for i := range prefix {
		if words[i] != prefix[i] {
			return false
		}
	}
	return true
}

func cursorWithoutBase(words []string, base string) []string {
	rem := append([]string{}, words...)
	for _, bw := range cursorWords(base) {
		for i, rw := range rem {
			if rw == bw {
				rem = append(rem[:i], rem[i+1:]...)
				break
			}
		}
	}
	return rem
}

func cursorHasPhrase(words, phrase []string) bool {
	if len(phrase) == 0 || len(phrase) > len(words) {
		return false
	}
	for i := 0; i <= len(words)-len(phrase); i++ {
		if cursorHasPrefix(words[i:], phrase) {
			return true
		}
	}
	return false
}

func isBoolOffered(offered []string) bool {
	if len(offered) != 2 {
		return false
	}
	return (offered[0] == "true" && offered[1] == "false") || (offered[0] == "false" && offered[1] == "true")
}

func cursorBaseModel(modelID, label string, configOptions []map[string]any) (string, string, error) {
	choices := ConfigOptionChoices(configOptions, "model")
	for _, c := range choices {
		if c.Value == modelID {
			return c.Value, c.Name, nil
		}
	}
	labelWords := cursorWords(label)
	bestLen := -1
	var bestVal, bestName string
	for _, c := range choices {
		nw := cursorWords(c.Name)
		if len(nw) > 0 && cursorHasPrefix(labelWords, nw) && len(nw) > bestLen {
			bestLen = len(nw)
			bestVal = c.Value
			bestName = c.Name
		}
	}
	if bestLen < 0 {
		vals := make([]string, 0, len(choices))
		for _, c := range choices {
			vals = append(vals, c.Value)
		}
		return "", "", fmt.Errorf("cursor model %q does not match ACP models %v", modelID, vals)
	}
	return bestVal, bestName, nil
}

func cursorEffortOptionIDs(configOptions []map[string]any) []string {
	var ids []string
	for _, opt := range configOptions {
		oid := optionIDOf(opt)
		if oid == "" {
			continue
		}
		_, _, offered := ConfigOptionValues(configOptions, oid)
		cat, _ := opt["category"].(string)
		if !isBoolOffered(offered) && (cat == "thought_level" || oid == "effort" || oid == "reasoning" || oid == "reasoning_effort") {
			ids = append(ids, oid)
		}
	}
	return ids
}

func cursorParameterTargets(modelID, label, base, baseName, effort string, configOptions []map[string]any, prefs map[string][]string) map[string]string {
	labelWords := cursorWords(label)
	baseWords := cursorWords(baseName)
	suffix := labelWords
	if cursorHasPrefix(labelWords, baseWords) {
		suffix = labelWords[len(baseWords):]
	}
	suffix = cursorWithoutBase(suffix, base)
	modelWords := cursorWithoutBase(cursorWords(modelID), base)

	targets := map[string]string{}
	for _, opt := range configOptions {
		oid := optionIDOf(opt)
		if oid == "" || oid == "mode" || oid == "model" {
			continue
		}
		choices := ConfigOptionChoices(configOptions, oid)
		offered := make([]string, 0, len(choices))
		for _, c := range choices {
			offered = append(offered, c.Value)
		}
		cat, _ := opt["category"].(string)
		if effort != "" && !isBoolOffered(offered) && (cat == "thought_level" || oid == "effort" || oid == "reasoning" || oid == "reasoning_effort") {
			if target := ResolvePreference(effort, offered, prefs); target != "" {
				targets[oid] = target
			}
			continue
		}
		if isBoolOffered(offered) && modelID != "" {
			enabled := cursorHasPhrase(modelWords, cursorWords(oid))
			if !enabled {
				for _, c := range choices {
					if c.Value == "true" && (cursorHasPhrase(modelWords, cursorWords(c.Name)) || cursorHasPhrase(suffix, cursorWords(c.Name))) {
						enabled = true
						break
					}
				}
			}
			if enabled {
				targets[oid] = "true"
			} else {
				targets[oid] = "false"
			}
			continue
		}
		if modelID != "" {
			bestLen := 0
			var bestVal string
			for _, c := range choices {
				vw := cursorWords(c.Value)
				nw := cursorWords(c.Name)
				if cursorHasPhrase(modelWords, vw) || cursorHasPhrase(suffix, nw) {
					score := len(vw)
					if len(nw) > score {
						score = len(nw)
					}
					if score > bestLen {
						bestLen = score
						bestVal = c.Value
					}
				}
			}
			if bestLen > 0 {
				targets[oid] = bestVal
			}
		}
	}
	return targets
}
