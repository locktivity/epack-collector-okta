package collector

import (
	"context"
	"time"

	"github.com/locktivity/epack/componentsdk"
)

// recentlyUsedWindow bounds the "recently used" SSWS token count at trust level.
const recentlyUsedWindow = 30 * 24 * time.Hour

// APITokens is the SSWS API-token surface. SSWS is the legacy auth method;
// reading tokens requires a SUPER_ADMIN-level scope.
//
// Collected at audit and above; trust omits it.
//
// Audit: active token count + recently-used (30d) count + per-token ID + name +
// status + created-at + created-by login + network-zone scope.
// Internal: + last-used.
//
// Hard rule: token secret values are not exposed by the Okta API and are never
// emitted.
type APITokens struct {
	TotalActiveCount  int `json:"total_active_count"`
	RecentlyUsedCount int `json:"recently_used_count"`

	Inventory []APITokenSummary `json:"inventory,omitempty"`
}

// APITokenSummary is a per-token row (audit+).
type APITokenSummary struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Status            string `json:"status"`
	CreatedAt         string `json:"created_at,omitempty"`
	CreatedByLogin    string `json:"created_by_login,omitempty"`
	NetworkZoneScoped *bool  `json:"network_zone_scoped,omitempty"`

	// Internal-level field.
	LastUsedAt string `json:"last_used_at,omitempty"`
}

func (c *Collector) collectAPITokens(ctx context.Context, level componentsdk.Level, users *userMetricsCollector) *APITokens {
	if !level.AtLeast(componentsdk.LevelAudit) {
		return nil
	}
	tokens, err := c.client.ListAPITokens(ctx)
	if err != nil {
		err = c.warnSurfaceRole("api tokens", "okta.apiTokens.read", "the SUPER_ADMIN role", err)
		c.gaps.notCollected(err, "/api_tokens")
		return nil
	}

	// Okta's token list holds only active tokens, and its token object has
	// no status. A listed token without one is active.
	for i := range tokens {
		if tokens[i].Status == "" {
			tokens[i].Status = StatusActive
		}
	}

	recentThreshold := c.config.now().Add(-recentlyUsedWindow)
	out := &APITokens{}
	for _, t := range tokens {
		if t.Status == StatusActive {
			out.TotalActiveCount++
			if t.LastUpdated.After(recentThreshold) {
				out.RecentlyUsedCount++
			}
		}
	}

	if !level.AtLeast(componentsdk.LevelAudit) {
		return out
	}

	loginByID := users.loginByID()
	out.Inventory = make([]APITokenSummary, 0, len(tokens))
	for i, t := range tokens {
		if users.err != nil && t.UserID != "" {
			c.gaps.notCollected(users.err, rowPointer("/api_tokens/inventory", i, "created_by_login"))
		}
		row := APITokenSummary{
			ID:                t.ID,
			Name:              t.Name,
			Status:            t.Status,
			CreatedAt:         formatTime(t.Created),
			CreatedByLogin:    loginByID[t.UserID],
			NetworkZoneScoped: boolPtr(len(t.Network.Include) > 0),
		}
		if level.AtLeast(componentsdk.LevelInternal) {
			row.LastUsedAt = formatTime(t.LastUpdated)
		}
		out.Inventory = append(out.Inventory, row)
	}

	return out
}
