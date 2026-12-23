package dnsintel

import (
	"testing"
	"time"
)

const (
	publicAnswer  = "203.0.113.10"
	privateAnswer = "192.168.1.20"
)

type rebindingStep struct {
	domain, answer string
	after          time.Duration
	want           bool
}

func TestRebindingDetector(t *testing.T) {
	cases := []struct {
		name  string
		steps []rebindingStep
	}{
		{"positive: public then private", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"rebind.example", privateAnswer, time.Second, true},
		}},
		{"positive: public then link-local", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"rebind.example", "169.254.1.1", time.Second, true},
		}},
		{"positive: public then private IPv6", []rebindingStep{
			{"rebind.example", "2001:db8::10", 0, false},
			{"rebind.example", "fd00::20", time.Second, true},
		}},
		{"positive: reported once per history", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"rebind.example", privateAnswer, time.Second, true},
			{"rebind.example", publicAnswer, time.Second, false},
			{"rebind.example", privateAnswer, time.Second, false},
		}},
		{"negative: empty input", []rebindingStep{
			{"", privateAnswer, 0, false},
			{"rebind.example", "", 0, false},
		}},
		{"near match: private then public", []rebindingStep{
			{"rebind.example", privateAnswer, 0, false},
			{"rebind.example", publicAnswer, time.Second, false},
		}},
		{"near match: private answer for another name", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"www.rebind.example", privateAnswer, time.Second, false},
		}},
		{"near match: just outside the private ranges", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"rebind.example", "172.32.0.1", time.Second, false},
			{"rebind.example", "192.169.0.1", time.Second, false},
			{"rebind.example", "11.0.0.1", time.Second, false},
			{"rebind.example", "169.253.255.255", time.Second, false},
		}},
		{"near match: public answer has expired", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"rebind.example", privateAnswer, 25 * time.Hour, false},
		}},
		{"benign: public name with rotating addresses", []rebindingStep{
			{"cdn.example", publicAnswer, 0, false},
			{"cdn.example", "198.51.100.7", time.Minute, false},
			{"cdn.example", "2001:db8::7", time.Minute, false},
		}},
		{"benign: alias, then its private address", []rebindingStep{
			{"nas.placeholder.example", "host.placeholder.example", 0, false},
			{"nas.placeholder.example", privateAnswer, time.Second, false},
		}},
		{"positive: an alias in between does not hide the public answer", []rebindingStep{
			{"rebind.example", publicAnswer, 0, false},
			{"rebind.example", "alias.example", time.Second, false},
			{"rebind.example", privateAnswer, time.Second, true},
		}},
		{"benign: internal name", []rebindingStep{
			{"nas.placeholder.example", privateAnswer, 0, false},
			{"nas.placeholder.example", "192.168.1.21", time.Minute, false},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := boundsBase
			r := NewRebindingDetector(24 * time.Hour)
			r.Now = func() time.Time { return now }
			for i, step := range tc.steps {
				now = now.Add(step.after)
				got := r.Check(step.domain, step.answer)
				if (got != nil) != step.want {
					t.Fatalf("step %d %s -> %s: result = %+v, want finding %t", i, step.domain, step.answer, got, step.want)
				}
				if got != nil && (!got.IsRebinding || got.Domain != step.domain || got.PrivateIP != step.answer || isPrivateIP(got.PublicIP)) {
					t.Fatalf("step %d: result = %+v", i, got)
				}
			}
		})
	}
}

func TestRebindingExpiryRemovesOldDomains(t *testing.T) {
	now := boundsBase
	r := NewRebindingDetector(time.Hour)
	r.Now = func() time.Time { return now }
	for _, domain := range []string{"a.example", "b.example", "c.example"} {
		r.Check(domain, publicAnswer)
		now = now.Add(20 * time.Minute)
	}
	r.Check("a.example", publicAnswer) // refreshed, so b.example is now the oldest
	now = now.Add(45 * time.Minute)
	r.Check("d.example", publicAnswer)

	if _, kept := r.history["b.example"]; kept {
		t.Error("expired domain is still tracked")
	}
	if got := r.Stats()["tracked_domains"].(int); got != 2 {
		t.Errorf("tracked domains = %d, want a.example and d.example", got)
	}
	if r.Evictions() != 0 {
		t.Errorf("expiry counted as %d evictions", r.Evictions())
	}
}
