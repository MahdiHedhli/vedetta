package dnsintel

import "testing"

func TestIsPrivateIP(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":           true,
		"172.16.0.1":         true,
		"192.168.0.1":        true,
		"::ffff:192.168.0.1": true,
		"169.254.0.1":        true,
		"169.254.255.255":    true,
		"::ffff:169.254.0.1": true,
		"fd00::1":            true,
		"203.0.113.10":       false,
		"169.253.255.255":    false,
		"0.0.0.0":            false,
		"::":                 false,
		"::1":                false,
		"fe80::":             false,
		"2001:db8::1":        false,
		"name.example":       false,
		"":                   false,
	}
	for ip, want := range cases {
		t.Run(ip, func(t *testing.T) {
			if got := isPrivateIP(ip); got != want {
				t.Errorf("isPrivateIP(%q) = %t, want %t", ip, got, want)
			}
		})
	}
}
