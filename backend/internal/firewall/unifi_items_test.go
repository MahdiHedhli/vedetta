package firewall

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Items that are not objects are skipped; the usable ones around them are kept.
func TestUniFiConnectorSkipsItemsThatAreNotObjects(t *testing.T) {
	const (
		junk  = `null, "text", 7, true, [], `
		ips   = `{"timestamp":1700000000,"proto":"tcp","srcip":"203.0.113.77","dstip":"198.51.100.2","msg":"synthetic ips"}`
		alarm = `{"timestamp":1700000000,"alarm":"synthetic firewall alarm"}`
	)
	cases := []struct {
		name, path, items, rule string
	}{
		{"ips", "/stat/event", junk + ips + ", null", "synthetic ips"},
		{"alarm", "/stat/alarm", junk + alarm + ", null", "synthetic firewall alarm"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				items := ""
				if strings.HasSuffix(r.URL.Path, tc.path) {
					items = tc.items
				}
				_, _ = io.WriteString(w, `{"data":[`+items+`]}`)
			}))
			defer ts.Close()

			uc := testConnector(t, ts, "test-api-key")
			if err := uc.Connect(context.Background()); err != nil {
				t.Fatal(err)
			}
			events, err := uc.Poll(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(events) != 1 || events[0].Rule != tc.rule {
				t.Fatalf("events = %+v, want the one usable item", events)
			}
		})
	}
}

func TestUniFiConnectorDiscoverRefusesItemThatIsNotAnObject(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"data":[null]}`)
	}))
	defer ts.Close()

	uc := testConnector(t, ts, "test-api-key")
	uc.baseURL = ts.URL
	if _, err := uc.Discover(context.Background()); err == nil {
		t.Fatal("Discover accepted a self response without an object")
	}
}
