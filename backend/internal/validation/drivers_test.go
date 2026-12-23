package validation

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"

	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
)

// drivers are what a case can name to happen around its deliveries. Each driver
// makes one delivery for every entry in an event's want list.
var drivers = map[string]func(*runner){
	"":                 func(r *runner) { r.pass(r.t.Context(), 0) },
	"restart":          playRestart,
	"storage_failure":  playStorageFailure,
	"concurrent":       playConcurrent,
	"deadline":         playDeadline,
	"core_unavailable": playCoreUnavailable,
	"foreign_token":    playForeignToken,
}

func (r *runner) passes() int { return len(r.item.Events[0].Want) }

// playRestart reopens the database with a new Core between deliveries.
func playRestart(r *runner) {
	r.t.Helper()
	for number := range r.passes() {
		if number > 0 {
			before := r.detectionState()
			r.restart()
			defer func() {
				if after := r.detectionState(); after != before {
					r.t.Errorf("findings changed after the restart:\n%s\nwas\n%s", after, before)
				}
			}()
		}
		r.pass(r.t.Context(), number)
	}
}

// detectionState renders every finding, so that two states can be compared.
func (r *runner) detectionState() string {
	r.t.Helper()
	var state string
	if err := r.db.QueryRow(`SELECT COALESCE(group_concat(row, char(10)), '') FROM (
		SELECT finding_id || ' ' || detector || ' ' || occurrence_count || ' ' || maximum_score || ' ' || last_seen
			|| ' ' || (SELECT COUNT(*) FROM finding_events e WHERE e.finding_id = f.finding_id)
			|| ' ' || (SELECT COUNT(*) FROM finding_evidence e WHERE e.finding_id = f.finding_id) AS row
		FROM findings f ORDER BY finding_id)`).Scan(&state); err != nil {
		r.t.Fatal(err)
	}
	return state
}

// playStorageFailure makes SQLite refuse the events that a pass wants to fail.
func playStorageFailure(r *runner) {
	r.t.Helper()
	for number := range r.passes() {
		if _, err := r.db.Exec(`CREATE TABLE refused (domain TEXT, source_ip TEXT)`); err != nil {
			r.t.Fatal(err)
		}
		for _, event := range r.item.Events {
			if event.Want[number] == "failed" {
				var fields struct {
					Domain   string `json:"domain"`
					SourceIP string `json:"source_ip"`
				}
				if err := json.Unmarshal(event.Record, &fields); err != nil {
					r.t.Fatal(err)
				}
				if _, err := r.db.Exec(`INSERT INTO refused VALUES (?, ?)`, fields.Domain, fields.SourceIP); err != nil {
					r.t.Fatal(err)
				}
			}
		}
		if _, err := r.db.Exec(`CREATE TRIGGER refuse BEFORE INSERT ON events WHEN EXISTS (
				SELECT 1 FROM refused WHERE domain = COALESCE(NEW.domain, '') AND source_ip IN ('', COALESCE(NEW.source_ip, '')))
			BEGIN SELECT RAISE(ABORT, 'refused by the validation harness'); END`); err != nil {
			r.t.Fatal(err)
		}
		r.pass(r.t.Context(), number)
		if _, err := r.db.Exec(`DROP TRIGGER refuse; DROP TABLE refused`); err != nil {
			r.t.Fatal(err)
		}
	}
}

// playConcurrent sends every batch as often as it has wanted dispositions, all at
// the same moment. Which delivery stores an event is open; how many do is not.
func playConcurrent(r *runner) {
	r.t.Helper()
	for _, batch := range r.batches() {
		r.expectDelivery(batch, 0, func() []delivery {
			results := make([]delivery, r.passes())
			start := make(chan struct{})
			var group sync.WaitGroup
			for i := range results {
				group.Go(func() {
					<-start
					results[i] = r.deliver(r.t.Context(), batch)
				})
			}
			close(start)
			group.Wait()
			return results
		})
	}
}

// deadlineAfter ends the request once Core has looked up the owner of a number of
// events, as if its deadline had passed there.
type deadlineAfter struct {
	inner processing.IdentityResolver
	mu    sync.Mutex
	left  int
	end   context.CancelFunc
}

func (d *deadlineAfter) ResolveEventIdentity(ctx context.Context, event models.Event, in processing.IdentityContext) (processing.IdentityResolution, error) {
	d.mu.Lock()
	if d.end != nil {
		if d.left == 0 {
			d.end()
		}
		d.left--
	}
	d.mu.Unlock()
	return d.inner.ResolveEventIdentity(ctx, event, in)
}

// playDeadline ends the first delivery at its first event that wants to fail.
func playDeadline(r *runner) {
	r.t.Helper()
	resolver := &deadlineAfter{inner: processing.StoreIdentityResolver{DB: r.db}}
	r.options = []processing.ProcessorOption{processing.WithIdentityResolver(resolver)}
	r.server.Processor = processing.NewProcessor(r.db, r.server.Enricher, r.options...)

	first := r.batches()[0]
	ctx, cancel := context.WithCancel(r.t.Context())
	defer cancel()
	resolver.left = slices.IndexFunc(first, func(item record) bool { return item.event.Want[0] == "failed" })
	resolver.end = cancel
	r.pass(ctx, 0)
	resolver.end = nil
	for number := 1; number < r.passes(); number++ {
		r.pass(r.t.Context(), number)
	}
}

// playCoreUnavailable tries each delivery against a stopped Core first, over TCP.
// That attempt must fail for the sender and leave no trace in Core.
func playCoreUnavailable(r *runner) {
	r.t.Helper()
	listening := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) { r.router.ServeHTTP(w, request) }))
	address := listening.URL
	listening.Close()
	for _, batch := range r.batches() {
		path, credential, body := r.request(batch)
		if status, _, err := postTCP(address+path, r.tokens[credential], body); err == nil {
			r.t.Fatalf("a stopped Core answered %d", status)
		}
	}
	if rows := countRows(r.storedRows()); rows != 0 {
		r.t.Errorf("%d events were stored while Core was down", rows)
	}

	r.restart()
	listening = httptest.NewServer(r.router)
	defer listening.Close()
	for number := range r.passes() {
		for _, batch := range r.batches() {
			r.expectDelivery(batch, number, func() []delivery {
				path, credential, body := r.request(batch)
				status, answer, err := postTCP(listening.URL+path, r.tokens[credential], body)
				if err != nil {
					r.t.Fatal(err)
				}
				return []delivery{r.readResponse(batch[0].origin, status, answer)}
			})
		}
	}
}

func postTCP(url, bearer string, body []byte) (int, []byte, error) {
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Authorization", "Bearer "+bearer)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	return response.StatusCode, answer, err
}

// playForeignToken sends every batch with credentials that do not belong to its
// source before the real delivery. Those requests are refused and count for nobody.
func playForeignToken(r *runner) {
	r.t.Helper()
	for _, batch := range r.batches() {
		path, own, body := r.request(batch)
		for _, credential := range []string{firstSensor, secondSensor, "ingest", "missing"} {
			if credential == own {
				continue
			}
			response := send(r.t.Context(), r.router, http.MethodPost, path, r.tokens[credential], nil, body)
			if response.Code != http.StatusForbidden && response.Code != http.StatusUnauthorized {
				r.t.Errorf("%s with the %s credential was answered with %d", path, credential, response.Code)
			}
		}
	}
	if rows := countRows(r.storedRows()); rows != 0 {
		r.t.Errorf("%d events were stored for foreign credentials", rows)
	}
	r.pass(r.t.Context(), 0)
}
