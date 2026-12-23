package dnsintel

import (
	"net"
	"testing"
	"time"
)

func newTestBypassDetector(t *testing.T, cooldown time.Duration) *BypassDetector {
	t.Helper()
	_, local, err := net.ParseCIDR("192.0.2.0/24")
	if err != nil {
		t.Fatal(err)
	}
	return NewBypassDetector([]*net.IPNet{local}, []string{"198.51.100.53"}, cooldown)
}

func TestBypassCheckResolver(t *testing.T) {
	cases := []struct {
		name, source, server string
		want                 bool
	}{
		{"positive: external resolver", "source", "203.0.113.53", true},
		{"positive: external IPv6 resolver", "source", "2001:db8::53", true},
		{"negative: no source", "", "203.0.113.53", false},
		{"negative: no server", "source", "", false},
		{"near match: just outside the local subnet", "source", "192.0.3.1", true},
		{"near match: next to a registered resolver", "source", "198.51.100.54", true},
		{"benign: registered local resolver", "source", "198.51.100.53", false},
		{"benign: resolver in a local subnet", "source", "192.0.2.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := newTestBypassDetector(t, time.Hour).Check(tc.source, tc.server)
			if (got != nil) != tc.want {
				t.Fatalf("result = %+v, want finding %t", got, tc.want)
			}
			if got != nil && (!got.IsBypass || got.SourceHash != tc.source || got.ExternalResolver != tc.server) {
				t.Fatalf("result = %+v", got)
			}
		})
	}
}

func TestBypassCooldownIsPerSource(t *testing.T) {
	b := newTestBypassDetector(t, time.Hour)
	if b.Check("first", "203.0.113.53") == nil {
		t.Fatal("first contact not reported")
	}
	if b.Check("first", "203.0.113.54") != nil {
		t.Error("source reported again inside its cooldown")
	}
	if b.Check("second", "203.0.113.53") == nil {
		t.Error("one source's cooldown silenced another")
	}

	b.CleanupStaleAlerts(time.Now().Add(30 * time.Minute))
	if b.Check("first", "203.0.113.53") != nil {
		t.Error("cleanup dropped an alert that was still cooling down")
	}
	b.CleanupStaleAlerts(time.Now().Add(2 * time.Hour))
	if got := b.GetAlertStatus()["recent_bypasses"].(int); got != 0 {
		t.Errorf("%d alerts left after the cooldown", got)
	}
	if b.Check("first", "203.0.113.53") == nil {
		t.Error("source not reported after its cooldown")
	}
}

func TestBypassAddLocalResolver(t *testing.T) {
	b := newTestBypassDetector(t, time.Hour)
	b.AddLocalResolver("203.0.113.53")
	b.AddLocalResolver("203.0.113.53")
	if b.Check("source", "203.0.113.53") != nil {
		t.Error("registered resolver reported as external")
	}
	if got := len(b.GetAlertStatus()["local_resolvers"].([]string)); got != 2 {
		t.Errorf("%d resolvers registered, want 2", got)
	}
}

func TestDetectPublicResolverBypass(t *testing.T) {
	b := newTestBypassDetector(t, time.Hour)
	cases := []struct {
		name, ip string
		want     bool
	}{
		{"positive: IPv4 resolver", "8.8.8.8", true},
		{"positive: IPv6 resolver", "2620:fe::fe", true},
		{"negative: empty", "", false},
		{"near match: neighbouring address", "8.8.8.9", false},
		{"near match: longer string", "8.8.8.88", false},
		{"benign: ordinary answer", publicAnswer, false},
		{"benign: local resolver", "192.0.2.1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ip, provider := b.DetectPublicResolverBypass(tc.ip)
			if (provider != "") != tc.want || (tc.want && ip != tc.ip) {
				t.Fatalf("ip=%q provider=%q, want finding %t", ip, provider, tc.want)
			}
		})
	}
}

func TestDetectDoHDotBypass(t *testing.T) {
	b := newTestBypassDetector(t, time.Hour)
	cases := []struct {
		name, domain string
		want         bool
	}{
		{"positive: exact name", "dns.google", true},
		{"positive: mixed case", "DNS.Quad9.net", true},
		{"positive: subdomain", "profile.dns.nextdns.io", true},
		{"negative: empty", "", false},
		{"near match: same ending without a dot", "notdns.google", false},
		{"near match: provider name as a prefix", "dns.google.example", false},
		{"near match: parent of a provider name", "nextdns.io", false},
		{"benign: ordinary name", "www.example", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := b.DetectDoHDotBypass(tc.domain); (got != "") != tc.want {
				t.Fatalf("provider = %q, want finding %t", got, tc.want)
			}
		})
	}
}
