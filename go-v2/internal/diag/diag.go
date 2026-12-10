package diag

import (
	"regexp"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

const redactLimit = 4096

var (
	// Strip both CSI (\x1b[...) and OSC (\x1b]...BEL or \x1b\\) escape sequences before secret matching.
	ansiRe       = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	headerLineRe = regexp.MustCompile(`(?im)^.*(?:authorization|(?:set-)?cookie)\s*[:=].*$`)
	kvSecretRe   = regexp.MustCompile(`(?i)(\b(?:[\w-]*(?:token|secret|password|api[_-]?key)|authorization|cookie)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;]+)`)
	authSchemeRe = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+\S+`)
	urlRe        = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[^\s<>"']+`)
	keyTokenRe   = regexp.MustCompile(`\b(?:sk-[\w-]+|xai-[A-Za-z0-9_-]{12,}|gh[pousr]_\w+|github_pat_[A-Za-z0-9_]+|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|tp-[A-Za-z0-9_-]{16,})\b`)
)

// RedactDiagnostic sanitizes untrusted worker diagnostic text (errors, warnings,
// stderr tails) before storing or returning it across the trust boundary.
func RedactDiagnostic(text string) string {
	text = ansiRe.ReplaceAllString(text, "")
	text = secrets.RedactString(text)
	text = headerLineRe.ReplaceAllString(text, "[redacted]")
	text = kvSecretRe.ReplaceAllString(text, "${1}[redacted]")
	text = authSchemeRe.ReplaceAllString(text, "[redacted]")
	text = urlRe.ReplaceAllString(text, "[redacted URL]")
	text = keyTokenRe.ReplaceAllString(text, "[redacted]")
	runes := []rune(text)
	if len(runes) > redactLimit {
		return string(runes[:redactLimit])
	}
	return text
}
