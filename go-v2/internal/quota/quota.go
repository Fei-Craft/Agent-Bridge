// Package quota defines the optional quota probing hook interface.
// Full provider-specific quota probing is deferred in v2; without a registered
// Provider, every worker reports status = "unknown" with the exact v1 schema.
package quota

import (
	"context"
	"strings"
	"sync"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
)

type Window struct {
	Name             string   `json:"name"`
	RemainingPercent *float64 `json:"remaining_percent"`
	ResetsAt         *string  `json:"resets_at"`
	ResetsInSec      *int     `json:"resets_in_sec"`
}

type Balance struct {
	Amount   string  `json:"amount"`
	Currency *string `json:"currency"`
}

type Status struct {
	Status    string   `json:"status"`
	Windows   []Window `json:"windows"`
	Balance   *Balance `json:"balance"`
	Plan      *string  `json:"plan"`
	Source    *string  `json:"source"`
	FetchedAt *string  `json:"fetched_at"`
	Cached    bool     `json:"cached"`
	Stale     bool     `json:"stale"`
	Detail    *string  `json:"detail"`
}

// Provider is an optional pluggable quota fetcher invoked by Registry.ListAgents.
type Provider interface {
	Fetch(ctx context.Context, agentName string, env map[string]string) Status
	Invalidate(agentName string)
}

var errorMarkers = []string{
	"quota",
	"rate limit",
	"rate_limit",
	"ratelimit",
	"usage limit",
	"insufficient balance",
	"insufficient_quota",
	"billing",
	"credits",
	"exceeded",
}

// Unknown constructs a Status with status="unknown" and current UTC fetched_at.
func Unknown(detail string, source ...string) Status {
	now := model.ISO()
	var src *string
	if len(source) > 0 && source[0] != "" {
		s := source[0]
		src = &s
	}
	return Status{
		Status:    "unknown",
		Windows:   []Window{},
		FetchedAt: &now,
		Source:    src,
		Detail:    &detail,
	}
}

// LooksLikeQuotaError detects provider error messages indicative of quota exhaustion.
func LooksLikeQuotaError(text string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, marker := range errorMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// NoopProvider is the default deferred quota hook returning status="unknown".
type NoopProvider struct {
	mu sync.Mutex
}

func (n *NoopProvider) Fetch(_ context.Context, _ string, _ map[string]string) Status {
	return Unknown("quota probing is deferred in agent-bridge v2")
}

func (n *NoopProvider) Invalidate(_ string) {
	n.mu.Lock()
	n.mu.Unlock()
}
