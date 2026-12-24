package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Suffixes under which a provider gives names to its customers. They do not identify
// an owner, so no built-in rule may cover them.
var sharedHostingSuffixes = map[string]models.WhitelistRule{
	"*.amazonaws.com":  {Name: "Amazon AWS", TagMatch: "beaconing"},
	"*.akamaiedge.net": {Name: "Akamai CDN"},
	"*.googleapis.com": {Name: "Google APIs", TagMatch: "beaconing"},
}

func TestSeededRulesLeaveOutSharedHosting(t *testing.T) {
	db := openCounterDB(t, true)
	if err := db.SeedDefaultWhitelistRules(); err != nil {
		t.Fatal(err)
	}
	for _, domain := range []string{
		"bucket.s3.amazonaws.com", "host.compute.amazonaws.com", "e1.a.akamaiedge.net", "bucket.storage.googleapis.com",
	} {
		if db.IsDomainWhitelisted(domain) {
			t.Errorf("a built-in rule covers the shared hosting name %s", domain)
		}
	}
	if !db.IsDomainWhitelisted("www.apple.com") {
		t.Error("the other built-in rules no longer match")
	}
}

// An upgrade switches off the rows that an earlier release seeded and leaves every
// rule alone that is not exactly such a row. It does so once.
func TestUpgradeDisablesOnlyUnmodifiedSharedHostingDefaults(t *testing.T) {
	for _, withFiles := range []bool{true, false} {
		name := "with migration files"
		if !withFiles {
			name = "without migration files"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("VEDETTA_MIGRATIONS_DIR", filepath.Join(dir, "siem", "migrations"))
			if withFiles {
				stageMigrationsUpTo(t, dir, "031")
			}
			path := filepath.Join(t.TempDir(), "older.db")
			db, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			// The state an earlier release leaves behind: 032 is not recorded.
			if _, err := db.Exec(`DELETE FROM schema_migrations WHERE id >= '032'`); err != nil {
				t.Fatal(err)
			}
			want := map[string]bool{}
			add := func(id string, rule models.WhitelistRule, enabledAfter bool) {
				t.Helper()
				rule.RuleID = id
				if _, err := db.CreateWhitelistRule(rule); err != nil {
					t.Fatal(err)
				}
				want[id] = enabledAfter
			}
			for pattern, rule := range sharedHostingSuffixes {
				rule.DomainPattern, rule.Category, rule.Enabled, rule.IsDefault = pattern, "cloud", true, true
				add("default "+pattern, rule, false)

				own := rule
				own.IsDefault = false
				add("own "+pattern, own, true)

				renamed := rule
				renamed.Name = "kept on purpose"
				add("renamed "+pattern, renamed, true)

				narrowed := rule
				narrowed.SourceIPPattern = "192.0.2.10"
				add("narrowed "+pattern, narrowed, true)

				off := rule
				off.Enabled = false
				add("off "+pattern, off, false)
			}
			add("other default", models.WhitelistRule{Name: "Netflix", DomainPattern: "*.netflix.com", Category: "cloud", Enabled: true, IsDefault: true}, true)

			reopen := func() {
				t.Helper()
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
				if db, err = Open(path); err != nil {
					t.Fatal(err)
				}
			}
			defer func() { db.Close() }()
			check := func() {
				t.Helper()
				rules, err := db.ListWhitelistRules()
				if err != nil {
					t.Fatal(err)
				}
				seen := 0
				for _, rule := range rules {
					enabled, ours := want[rule.RuleID]
					if !ours {
						continue
					}
					seen++
					if rule.Enabled != enabled {
						t.Errorf("%s: enabled = %v, want %v", rule.RuleID, rule.Enabled, enabled)
					}
				}
				if seen != len(want) {
					t.Errorf("%d of %d rules are left", seen, len(want))
				}
			}

			if withFiles {
				stageMigrations(t, dir)
			}
			reopen()
			check()
			if head, err := db.SchemaHead(context.Background()); err != nil || head != ExpectedSchemaMigration {
				t.Errorf("schema head = %q, %v", head, err)
			}

			// Switching one back on is the operator's decision and has to last.
			if err := db.UpdateWhitelistRule("default *.amazonaws.com", true); err != nil {
				t.Fatal(err)
			}
			want["default *.amazonaws.com"] = true
			reopen()
			check()
		})
	}
}

// The embedded statement used without migration files must match migration 032.
func TestSharedHostingRulesStatementParity(t *testing.T) {
	script, err := os.ReadFile(filepath.Join(findMigrationsDir(t), sharedHostingRulesMigration))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.TrimSpace(string(script)), "\n"+disableSharedHostingRules+";") {
		t.Errorf("migration 032 does not end with the embedded statement:\n%s", disableSharedHostingRules)
	}
}
