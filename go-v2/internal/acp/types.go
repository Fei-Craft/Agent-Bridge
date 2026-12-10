package acp

import (
	"fmt"
	"strings"
)

const (
	ProtocolV1 = 1
	ProtocolV2 = 2
)

// ConfigChoice represents a single value/name pair inside an ACP select config option.
type ConfigChoice struct {
	Value string
	Name  string
}

// optionIDOf extracts v2 `configId` or v1 `id` from a raw config option map.
func optionIDOf(opt map[string]any) string {
	if s, ok := opt["configId"].(string); ok && s != "" {
		return s
	}
	if s, ok := opt["id"].(string); ok && s != "" {
		return s
	}
	return ""
}

// optionCurrentValueOf extracts `currentValue` or `current_value` as a string
// (handling both string select values and boolean v2 values).
func optionCurrentValueOf(opt map[string]any) (string, bool) {
	for _, k := range []string{"currentValue", "current_value"} {
		v, ok := opt[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			return x, true
		case bool:
			if x {
				return "true", true
			}
			return "false", true
		}
	}
	return "", false
}

func isBooleanConfigOption(opt map[string]any) bool {
	if typ, ok := opt["type"].(string); ok && strings.EqualFold(typ, "boolean") {
		return true
	}
	if _, isBool := opt["currentValue"].(bool); isBool {
		return true
	}
	if _, isBool := opt["current_value"].(bool); isBool {
		return true
	}
	return false
}

// ConfigOptionType reports whether optionID is advertised as a v2 "boolean" or "id" (select) option.
func ConfigOptionType(configOptions []map[string]any, optionID string) string {
	for _, opt := range configOptions {
		if optionIDOf(opt) != optionID {
			continue
		}
		if isBooleanConfigOption(opt) {
			return "boolean"
		}
		return "id"
	}
	return "id"
}

// ConfigOptionChoices collects flattened (value, name) pairs for an ACP config option,
// descending into v1 (`group`) or v2 (`groupId`) option groups.
func ConfigOptionChoices(configOptions []map[string]any, optionID string) []ConfigChoice {
	for _, opt := range configOptions {
		if optionIDOf(opt) != optionID {
			continue
		}
		if isBooleanConfigOption(opt) {
			return []ConfigChoice{
				{Value: "true", Name: "true"},
				{Value: "false", Name: "false"},
			}
		}
		return flattenChoices(opt["options"])
	}
	return nil
}

func flattenChoices(raw any) []ConfigChoice {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	var out []ConfigChoice
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if val, ok := m["value"].(string); ok {
			name, _ := m["name"].(string)
			if name == "" {
				name = val
			}
			out = append(out, ConfigChoice{Value: val, Name: name})
			continue
		}
		if nested, ok := m["options"]; ok {
			out = append(out, flattenChoices(nested)...)
		}
	}
	return out
}

// ConfigOptionValues returns (currentValue, hasCurrent, offeredValues) for optionID,
// supporting both ACP v1 (`id`) and ACP v2 (`configId`) plus grouped select options.
func ConfigOptionValues(configOptions []map[string]any, optionID string) (string, bool, []string) {
	for _, opt := range configOptions {
		if optionIDOf(opt) != optionID {
			continue
		}
		cur, has := optionCurrentValueOf(opt)
		choices := ConfigOptionChoices(configOptions, optionID)
		vals := make([]string, 0, len(choices))
		for _, c := range choices {
			vals = append(vals, c.Value)
		}
		return cur, has, vals
	}
	return "", false, nil
}

// ExtractConfigOptions reads `configOptions` (or `config_options`) from a decoded JSON response map.
func ExtractConfigOptions(resp map[string]any) ([]map[string]any, bool) {
	if resp == nil {
		return nil, false
	}
	raw, ok := resp["configOptions"]
	if !ok {
		raw, ok = resp["config_options"]
	}
	if !ok {
		return nil, false
	}
	arr, ok := raw.([]any)
	if !ok {
		return nil, false
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, true
}

// PermissionOption represents one choice in session/request_permission (v1 and v2).
type PermissionOption struct {
	OptionID string `json:"optionId"`
	Name     string `json:"name,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

// PickPermissionOption picks the best option according to policy ("allow_once", "allow_always", "deny").
func PickPermissionOption(options []PermissionOption, policy string) *PermissionOption {
	if policy == "deny" || len(options) == 0 {
		return nil
	}
	allowAlwaysFirst := policy == "allow_always"
	bestScore := 1000
	var best *PermissionOption
	for i := range options {
		opt := options[i]
		kind := strings.ReplaceAll(strings.ToLower(opt.Kind), "_", "-")
		oid := strings.ReplaceAll(strings.ToLower(opt.OptionID), "_", "-")
		blob := kind + " " + oid
		var score int
		switch {
		case strings.Contains(blob, "allow-always") || kind == "allow-always":
			if !allowAlwaysFirst {
				continue
			}
			score = 0
		case strings.Contains(blob, "allow-once") || kind == "allow-once" || strings.HasPrefix(strings.TrimSpace(blob), "allow"):
			if allowAlwaysFirst {
				score = 1
			} else {
				score = 0
			}
		case strings.Contains(blob, "reject") || strings.Contains(blob, "deny"):
			score = 95
		default:
			if allowAlwaysFirst {
				score = 50
			} else {
				score = 90
			}
		}
		if best == nil || score < bestScore {
			cp := opt
			best = &cp
			bestScore = score
		}
	}
	return best
}

// TextOf extracts readable text from an ACP content block or content block array.
func TextOf(content any) string {
	switch v := content.(type) {
	case nil:
		return ""
	case string:
		return v
	case map[string]any:
		if s, ok := v["text"].(string); ok {
			return s
		}
		if nested, ok := v["content"]; ok {
			return TextOf(nested)
		}
		return ""
	case []any:
		var b strings.Builder
		for _, item := range v {
			b.WriteString(TextOf(item))
		}
		return b.String()
	default:
		return fmt.Sprint(v)
	}
}
