package dnsintel

import (
	"strings"
	"testing"
)

// An exemption covers a domain and its subdomains, not a different registered
// name that happens to end in the same characters.
func TestScoreDGAExemptionsMatchWholeLabels(t *testing.T) {
	const random = "x7kq9zw4vb2nj8fhd3"
	for _, exempt := range knownBenignHighEntropyDomains {
		for _, domain := range []string{exempt, random + "." + exempt, "A." + random + "." + strings.ToUpper(exempt) + "."} {
			if result := ScoreDGA(domain); result.Score != 0 || result.IsDGA {
				t.Errorf("%s is no longer exempt: %+v", domain, result)
			}
		}
		if exempt == "cdn.cloudflare.net" {
			continue // its parent is exempt too, so the name below is a subdomain
		}
		if result := ScoreDGA(random + exempt); !result.IsDGA {
			t.Errorf("%s is exempt: %+v", random+exempt, result)
		}
	}
}
