package store

import (
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

func TestDomainPatternMatching(t *testing.T) {
	for _, tc := range []struct {
		domain, pattern string
		want            bool
	}{
		{"www.x.example", "*.x.example", true},
		{"a.b.x.example", "*.x.example", true},
		{"x.example", "*.x.example", false}, // the name itself needs its own rule
		{".x.example", "*.x.example", false},
		{"evilx.example", "*.x.example", false},
		{"www.x.example.evil.example", "*.x.example", false},
		{"wwwxx.example", "*.x.example", false}, // a dot in a pattern is only a dot
		{"WWW.X.Example", "*.x.example", true},
		{"www.x.example", "*.X.EXAMPLE", true},
		{"www.x.example.", "*.x.example", true},
		{"www.x.example", "*.x.example.", true},
		{"www.x.example", " *.x.example ", true},
		{"x.example", "x.example", true},
		{"www.x.example", "x.example", false},
		{"_tcp.local", "_tcp.local", true},
		{"_ipp._tcp.local", "*.local", true},
		{"cdn7.x.example", "cdn?.x.example", true},
		{"cdn.x.example", "cdn?.x.example", false},
		{"cdn77.x.example", "cdn?.x.example", false},
		{"cdn\uFFFD.x.example", "cdn?.x.example", true},
		{"api-eu.x.example", "api-*.x.example", true},
		{"api-eu.y.example", "api-*.x.example", false},
		{"aab.example", "*a*b.example", true},
		{"anything.example", "*", true},
		{"a+b.example", "a+b.example", true},
		{"aab.example", "a+b.example", false},
		{"x.example", "", false},
		{"", "*.x.example", false},
		{"", ".", false},
	} {
		if got := matchesDomainPattern(tc.domain, tc.pattern); got != tc.want {
			t.Errorf("matchesDomainPattern(%q, %q) = %v, want %v", tc.domain, tc.pattern, got, tc.want)
		}
	}
}

// The seeded defaults are all wildcard rules, so they only work if wildcards do.
func TestWildcardWhitelistRulesMatchSubdomains(t *testing.T) {
	db := openCounterDB(t, true)
	if err := db.SeedDefaultWhitelistRules(); err != nil {
		t.Fatal(err)
	}
	rule, err := db.CreateWhitelistRule(models.WhitelistRule{Name: "custom", DomainPattern: "*.home.example", Category: "custom", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]bool{
		"www.apple.com": true, "WWW.Apple.com.": true, "printer.local": true, "nas.home.example": true,
		"apple.com": false, "evilapple.com": false, "home.example": false, "other.example": false, "": false,
	} {
		if got := db.IsDomainWhitelisted(domain); got != want {
			t.Errorf("IsDomainWhitelisted(%q) = %v, want %v", domain, got, want)
		}
	}
	if err := db.UpdateWhitelistRule(rule.RuleID, false); err != nil {
		t.Fatal(err)
	}
	if db.IsDomainWhitelisted("nas.home.example") {
		t.Error("a disabled rule still matches")
	}
}

func TestDomainPatternMatchingDoesNotAllocate(t *testing.T) {
	if got := testing.AllocsPerRun(100, func() { matchesDomainPattern("a.b.c.d.example", "*.x.example") }); got != 0 {
		t.Errorf("one comparison allocates %v times", got)
	}
}
