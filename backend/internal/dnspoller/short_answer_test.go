package dnspoller

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

func newShortAnswerStore(t *testing.T) (*store.DB, *processing.Processor) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "short-answer.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, processing.NewProcessor(db, dnsintel.NewEnricher(nil))
}

func requireStoredAnswer(t *testing.T, db *store.DB, domain, answer string) {
	t.Helper()
	result, err := db.QueryEvents(store.EventQueryParams{Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	if result.Total != 1 || result.Events[0].ResolvedIP != answer {
		t.Fatalf("stored events = %+v, want one that resolved to %s", result.Events, answer)
	}
}

func TestAdGuardPollerStoresShortIPv6Answers(t *testing.T) {
	for _, answer := range []string{"::", "::1"} {
		t.Run(answer, func(t *testing.T) {
			db, processor := newShortAnswerStore(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"data":[{"answer":[{"type":"AAAA","value":%q,"ttl":10}],"client":"192.0.2.10","elapsedMs":"0.1",`+
					`"reason":"FilteredBlackList","question":{"class":"IN","name":"short.example","type":"AAAA"},"time":%q}],"oldest":""}`,
					answer, time.Now().UTC().Format(time.RFC3339Nano))
			}))
			defer server.Close()

			client := NewAdGuardHTTPClient(server.URL, "", "")
			NewAdGuardPoller(client, db, processor, api.NewActivityLog(10), time.Minute).poll()
			requireStoredAnswer(t, db, "short.example", answer)
		})
	}
}

func TestPiHolePollerStoresShortIPv6Targets(t *testing.T) {
	for _, target := range []string{"::", "::1"} {
		t.Run(target, func(t *testing.T) {
			db, processor := newShortAnswerStore(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				fmt.Fprintf(w, `{"queries":[{"id":1,"time":%d,"type":"AAAA","domain":"short.example","cname":%q,"status":"GRAVITY_CNAME",`+
					`"client":{"ip":"192.0.2.10"},"dnssec":"UNKNOWN","reply":{"type":"IP","time":0.1}}],"cursor":1}`,
					time.Now().Unix(), target)
			}))
			defer server.Close()

			client := NewPiHoleClient(server.URL, "")
			NewPoller(client, db, processor, api.NewActivityLog(10), time.Minute).poll()
			requireStoredAnswer(t, db, "short.example", target)
		})
	}
}
