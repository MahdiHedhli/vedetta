package processing

import "testing"

func TestPrimaryAnswerPrefersAddresses(t *testing.T) {
	for _, tc := range []struct {
		answers []string
		want    string
	}{
		{nil, ""},
		{[]string{"alias.example", "192.0.2.1", "192.0.2.2"}, "192.0.2.1"},
		{[]string{"alias.example", "2001:db8::1"}, "2001:db8::1"},
		{[]string{"192.0.2.1", "alias.example"}, "192.0.2.1"},
		{[]string{"", "alias.example", "other.example"}, "alias.example"},
		{[]string{"", ""}, ""},
	} {
		if got := PrimaryAnswer(tc.answers); got != tc.want {
			t.Errorf("PrimaryAnswer(%q) = %q, want %q", tc.answers, got, tc.want)
		}
	}
}
