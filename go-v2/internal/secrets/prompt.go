package secrets

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"
)

// PromptFunc can be overridden in tests to supply secret input without a TTY.
var PromptFunc = promptTerminal

// PromptSecret reads a secret without echoing characters. Refuses non-TTY stdin.
func PromptSecret(prompt string) (string, error) {
	return PromptFunc(prompt)
}

func promptTerminal(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("A secure terminal is required; refusing to echo secret input.")
	}
	fmt.Fprint(os.Stderr, prompt)
	raw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		clear(raw)
		return "", fmt.Errorf("A secure terminal is required; refusing to echo secret input: %w", err)
	}
	defer clear(raw)
	return strings.TrimRight(string(raw), "\r\n"), nil
}
