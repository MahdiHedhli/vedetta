package store

import (
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// CreateWhitelistRule creates a new whitelist rule. If rule_id is empty, generates UUID.
func (db *DB) CreateWhitelistRule(rule models.WhitelistRule) (*models.WhitelistRule, error) {
	if rule.RuleID == "" {
		rule.RuleID = uuid.New().String()
	}
	if rule.CreatedAt.IsZero() {
		rule.CreatedAt = time.Now().UTC()
	}

	_, err := db.Exec(`
		INSERT INTO whitelist_rules (rule_id, name, description, domain_pattern, source_ip_pattern,
		                             tag_match, category, is_default, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rule.RuleID, rule.Name, rule.Description, rule.DomainPattern, rule.SourceIPPattern,
		rule.TagMatch, rule.Category, rule.IsDefault, rule.Enabled, rule.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("create whitelist rule: %w", err)
	}

	return &rule, nil
}

// ListWhitelistRules returns all whitelist rules ordered by category, then name.
func (db *DB) ListWhitelistRules() ([]models.WhitelistRule, error) {
	rows, err := db.Query(`
		SELECT rule_id, name, COALESCE(description, ''), COALESCE(domain_pattern, ''),
		       COALESCE(source_ip_pattern, ''), COALESCE(tag_match, ''), category, is_default,
		       enabled, created_at
		FROM whitelist_rules
		ORDER BY category, name`)
	if err != nil {
		return nil, fmt.Errorf("list whitelist rules: %w", err)
	}
	defer rows.Close()

	var rules []models.WhitelistRule
	for rows.Next() {
		var r models.WhitelistRule
		if err := rows.Scan(&r.RuleID, &r.Name, &r.Description, &r.DomainPattern, &r.SourceIPPattern,
			&r.TagMatch, &r.Category, &r.IsDefault, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan whitelist rule: %w", err)
		}
		rules = append(rules, r)
	}
	if rules == nil {
		rules = []models.WhitelistRule{}
	}
	return rules, rows.Err()
}

// UpdateWhitelistRule toggles the enabled state of a whitelist rule.
func (db *DB) UpdateWhitelistRule(ruleID string, enabled bool) error {
	_, err := db.Exec(`UPDATE whitelist_rules SET enabled = ? WHERE rule_id = ?`, enabled, ruleID)
	if err != nil {
		return fmt.Errorf("update whitelist rule: %w", err)
	}
	return nil
}

// DeleteWhitelistRule removes a whitelist rule. Only allows deleting non-default rules.
func (db *DB) DeleteWhitelistRule(ruleID string) error {
	// Check if it's a default rule
	var isDefault bool
	err := db.QueryRow(`SELECT is_default FROM whitelist_rules WHERE rule_id = ?`, ruleID).Scan(&isDefault)
	if err != nil {
		return fmt.Errorf("check whitelist rule: %w", err)
	}
	if isDefault {
		return fmt.Errorf("cannot delete default whitelist rule: %s", ruleID)
	}

	_, err = db.Exec(`DELETE FROM whitelist_rules WHERE rule_id = ?`, ruleID)
	if err != nil {
		return fmt.Errorf("delete whitelist rule: %w", err)
	}
	return nil
}

// IsDomainWhitelisted checks if a domain matches any enabled whitelist rule.
// This is used by the Enricher to avoid scoring known-good traffic.
func (db *DB) IsDomainWhitelisted(domain string) bool {
	if domain == "" {
		return false
	}
	domain = normalizeRuleDomain(domain)

	rows, err := db.Query(`
		SELECT domain_pattern 
		FROM whitelist_rules 
		WHERE enabled = TRUE AND domain_pattern != ''
	`)
	if err != nil {
		return false
	}
	defer rows.Close()

	for rows.Next() {
		var pattern string
		if err := rows.Scan(&pattern); err != nil {
			continue
		}
		if matchesDomainPattern(domain, pattern) {
			return true
		}
	}
	return false
}

// IsEventWhitelisted checks whether an event matches any enabled whitelist rule
// by tag or source-IP pattern. This is the firewall_log counterpart to
// IsDomainWhitelisted (which keys on the queried domain). A rule matches when:
//   - its tag_match is non-empty AND appears in the event's tags, OR
//   - its source_ip_pattern is non-empty AND matches the event's source IP.
//
// Rules that only carry a domain_pattern never match here — firewall events have
// no domain — so DNS whitelist rules do not accidentally suppress firewall events.
// Returns the matching rule name (for tagging/observability) and true on a match.
func (db *DB) IsEventWhitelisted(tags []string, sourceIP string) (string, bool) {
	if len(tags) == 0 && sourceIP == "" {
		return "", false
	}
	sourceIP = strings.TrimSpace(sourceIP)

	rows, err := db.Query(`
		SELECT name, COALESCE(tag_match, ''), COALESCE(source_ip_pattern, '')
		FROM whitelist_rules
		WHERE enabled = TRUE AND (tag_match != '' OR source_ip_pattern != '')
	`)
	if err != nil {
		return "", false
	}
	defer rows.Close()

	for rows.Next() {
		var name, tagMatch, ipPattern string
		if err := rows.Scan(&name, &tagMatch, &ipPattern); err != nil {
			continue
		}
		if tagMatch != "" {
			for _, t := range tags {
				if t == tagMatch {
					return name, true
				}
			}
		}
		if ipPattern != "" && sourceIP != "" && matchesIPPattern(sourceIP, ipPattern) {
			return name, true
		}
	}
	return "", false
}

// matchesIPPattern supports exact match and simple glob (* and ?) matching for
// source IP patterns (e.g. "192.0.2.10", "192.0.2.*").
func matchesIPPattern(ip, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	return pattern != "" && matchesGlob(ip, pattern)
}

// matchesDomainPattern compares names without regard to case or a trailing dot.
// A pattern without wildcards matches that name only. "*.x.example" matches every
// name below x.example but not x.example itself, which needs its own rule.
func matchesDomainPattern(domain, pattern string) bool {
	domain, pattern = normalizeRuleDomain(domain), normalizeRuleDomain(pattern)
	if domain == "" || pattern == "" || domain[0] == '.' {
		return false
	}
	return matchesGlob(domain, pattern)
}

func normalizeRuleDomain(value string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(value)), ".")
}

// matchesGlob reports whether pattern covers all of value. "*" stands for any run
// of characters, dots included, "?" for exactly one character, and everything else
// for itself. It allocates nothing, because every rule is tried on every event.
func matchesGlob(value, pattern string) bool {
	v, p := 0, 0
	star, retry := -1, 0 // the last "*" and where the text after it was last tried
	for v < len(value) {
		if p < len(pattern) {
			switch pattern[p] {
			case '*':
				star, retry = p, v
				p++
				continue
			case '?':
				_, size := utf8.DecodeRuneInString(value[v:])
				v += size
				p++
				continue
			case value[v]:
				v++
				p++
				continue
			}
		}
		if star < 0 {
			return false
		}
		retry++
		v, p = retry, star+1
	}
	return strings.Trim(pattern[p:], "*") == ""
}

// sharedHostingRulesMigration is applied by applyInlineFallback when the binary
// runs without the migration files.
const sharedHostingRulesMigration = "032_shared_hosting_rules.sql"

// disableSharedHostingRules must stay in lockstep with migration 032.
const disableSharedHostingRules = `UPDATE whitelist_rules
SET enabled = FALSE
WHERE is_default = TRUE
  AND COALESCE(source_ip_pattern, '') = ''
  AND (name, domain_pattern, COALESCE(tag_match, ''), category) IN (VALUES
      ('Amazon AWS',  '*.amazonaws.com',  'beaconing', 'cloud'),
      ('Akamai CDN',  '*.akamaiedge.net', '',          'cloud'),
      ('Google APIs', '*.googleapis.com', 'beaconing', 'cloud'))`

// applySharedHostingRulesMigration does what migration 032 does, once, for a
// database that is opened without the migration files.
func (db *DB) applySharedHostingRulesMigration() error {
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE id = ?`, sharedHostingRulesMigration).Scan(&applied); err != nil {
		return fmt.Errorf("check migration 032: %w", err)
	}
	if applied > 0 {
		return nil
	}
	if _, err := db.Exec(disableSharedHostingRules); err != nil {
		return fmt.Errorf("disable shared hosting rules: %w", err)
	}
	return nil
}

// SeedDefaultWhitelistRules adds the built-in DNS rules once.
func (db *DB) SeedDefaultWhitelistRules() error {
	// Check if the DNS-side default rules already exist. We deliberately scope the
	// guard to non-firewall defaults: migration 017 seeds firewall-category
	// defaults (category = 'firewall') independently, and a global is_default>0
	// guard would let those suppress the DNS defaults from ever being seeded.
	var count int
	err := db.QueryRow(`SELECT COUNT(*) FROM whitelist_rules WHERE is_default = TRUE AND category != 'firewall'`).Scan(&count)
	if err != nil {
		return fmt.Errorf("check default rules: %w", err)
	}
	if count > 0 {
		// DNS default rules already seeded
		return nil
	}

	// Only names whose owner is known belong here. Where a provider hands out names
	// to its customers, the suffix does not say who is behind one, and a match would
	// skip the behavioral checks. Migration 032 lists the rules left out for that.
	defaultRules := []models.WhitelistRule{
		{
			RuleID:        uuid.New().String(),
			Name:          "Apple Services",
			DomainPattern: "*.apple.com",
			Category:      "apple",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "iCloud",
			DomainPattern: "*.icloud.com",
			Category:      "apple",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Apple CDN",
			DomainPattern: "*.cdn-apple.com",
			Category:      "apple",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Apple Push",
			DomainPattern: "*.push.apple.com",
			TagMatch:      "beaconing",
			Category:      "apple",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Bonjour/mDNS",
			DomainPattern: "*.local",
			Category:      "mdns",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "mDNS Service Discovery",
			DomainPattern: "_tcp.local",
			Category:      "mdns",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "mDNS UDP Discovery",
			DomainPattern: "_udp.local",
			Category:      "mdns",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Multicast DNS",
			DomainPattern: "*.mcast.net",
			Category:      "mdns",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Google Services",
			DomainPattern: "*.google.com",
			TagMatch:      "beaconing",
			Category:      "cloud",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Googlecast",
			DomainPattern: "*.googlecast.com",
			Category:      "iot",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Microsoft Services",
			DomainPattern: "*.microsoft.com",
			TagMatch:      "beaconing",
			Category:      "cloud",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Windows Update",
			DomainPattern: "*.windowsupdate.com",
			Category:      "os_updates",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Ubuntu Updates",
			DomainPattern: "*.ubuntu.com",
			Category:      "os_updates",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "NTP",
			DomainPattern: "*.ntp.org",
			TagMatch:      "beaconing",
			Category:      "os_updates",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:          uuid.New().String(),
			Name:            "Cloudflare DNS",
			SourceIPPattern: "1.1.1.1",
			Category:        "cloud",
			IsDefault:       true,
			Enabled:         true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Netflix",
			DomainPattern: "*.netflix.com",
			Category:      "cloud",
			IsDefault:     true,
			Enabled:       true,
		},
		{
			RuleID:        uuid.New().String(),
			Name:          "Spotify",
			DomainPattern: "*.spotify.com",
			TagMatch:      "beaconing",
			Category:      "cloud",
			IsDefault:     true,
			Enabled:       true,
		},
	}

	for _, rule := range defaultRules {
		if rule.CreatedAt.IsZero() {
			rule.CreatedAt = time.Now().UTC()
		}
		_, err := db.CreateWhitelistRule(rule)
		if err != nil {
			return fmt.Errorf("seed default rule %s: %w", rule.Name, err)
		}
	}

	return nil
}
