package validation

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/dnspoller"
	"github.com/vedetta-network/vedetta/backend/internal/firewall"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
	"github.com/vedetta-network/vedetta/backend/internal/threatintel"
)

const (
	setupCode    = "validation-setup-code"
	firstSensor  = "sensor-placeholder-1"
	secondSensor = "sensor-placeholder-2"
)

// fixedBase is what the offsets of a fixture count from, so that its events do not
// depend on the day of the run.
var fixedBase = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// --- Database template ---

// template is a database file built once from the migrations, with the credentials
// every case uses. Each case works on its own copy.
type template struct {
	path   string
	tokens map[string]string // "admin", "ingest", or a sensor ID
}

var buildTemplate = sync.OnceValues(func() (template, error) {
	dir, err := os.MkdirTemp("", "vedetta-validation")
	if err != nil {
		return template{}, err
	}
	cleanups = append(cleanups, func() { os.RemoveAll(dir) })
	made := template{path: filepath.Join(dir, "template.db"), tokens: map[string]string{}}
	db, err := store.Open(made.path)
	if err != nil {
		return made, err
	}
	defer db.Close()

	// store.Open falls back to a built-in schema when it finds no migrations.
	files, err := filepath.Glob(filepath.Join(repoRoot, "siem", "migrations", "*.sql"))
	if err != nil {
		return made, err
	}
	var applied int
	if err := db.QueryRow(`SELECT COUNT(*) FROM schema_migrations`).Scan(&applied); err != nil {
		return made, err
	}
	if len(files) == 0 || applied != len(files) {
		return made, fmt.Errorf("database has %d migrations applied, repository has %d", applied, len(files))
	}

	router := api.NewRouter(&api.Server{DB: db, SetupCode: setupCode})
	mint := func(name, path, bearer string, body map[string]any, headers map[string]string, tokenKey string) error {
		response := send(context.Background(), router, http.MethodPost, path, bearer, headers, mustJSON(body))
		var out map[string]any
		if response.Code/100 != 2 || json.Unmarshal(response.Body.Bytes(), &out) != nil {
			return fmt.Errorf("create %s credential: %d %s", name, response.Code, response.Body)
		}
		made.tokens[name], _ = out[tokenKey].(string)
		if made.tokens[name] == "" {
			return fmt.Errorf("create %s credential: no %s in %v", name, tokenKey, slices.Collect(maps.Keys(out)))
		}
		return nil
	}
	for _, sensor := range []string{firstSensor, secondSensor} {
		body := map[string]any{"sensor_id": sensor, "hostname": "placeholder", "os": "linux", "arch": "amd64", "cidr": "192.0.2.0/24", "version": "test"}
		if err := mint(sensor, "/api/v1/sensor/register", "", body, map[string]string{"X-Vedetta-Setup-Code": setupCode}, "auth_token"); err != nil {
			return made, err
		}
	}
	if err := mint("admin", "/api/v1/auth/tokens", "", map[string]any{"scope": "admin"}, map[string]string{"X-Vedetta-Setup-Code": setupCode}, "token"); err != nil {
		return made, err
	}
	if err := mint("ingest", "/api/v1/auth/tokens", made.tokens["admin"], map[string]any{"scope": "ingest"}, nil, "token"); err != nil {
		return made, err
	}
	return made, nil
})

// --- One case's Core ---

// core is a running Core with everything the harness has sent it so far.
type core struct {
	t        *testing.T
	base     time.Time
	path     string
	tokens   map[string]string
	options  []processing.ProcessorOption
	db       *store.DB
	server   *api.Server
	router   http.Handler
	threats  *threatintel.ThreatIntelDB
	devices  map[string]string // fixture name -> device ID
	mu       sync.Mutex
	sent     Dispositions
	bySource map[string]processing.BatchAccounting
}

func newCore(t *testing.T, base time.Time) *core {
	t.Helper()
	made, err := buildTemplate()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(made.path)
	if err != nil {
		t.Fatal(err)
	}
	c := &core{
		t: t, base: base, path: filepath.Join(t.TempDir(), "core.db"), tokens: made.tokens,
		devices: map[string]string{}, bySource: map[string]processing.BatchAccounting{},
	}
	if err := os.WriteFile(c.path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	c.start()
	t.Cleanup(func() { c.db.Close() })
	return c
}

// start opens the database and wires Core as cmd/vedetta does.
func (c *core) start() {
	c.t.Helper()
	db, err := store.Open(c.path)
	if err != nil {
		c.t.Fatal(err)
	}
	threats, err := threatintel.NewThreatIntelDB(db.DB)
	if err != nil {
		c.t.Fatal(err)
	}
	enricher := dnsintel.NewEnricherWithWhitelist(threats, db.IsDomainWhitelisted)
	enricher.FirewallWhitelisted = db.IsEventWhitelisted
	enricher.DeviceByIP = func(ip string) *models.Device {
		device, err := db.GetDeviceByIP(ip)
		if err != nil {
			return nil
		}
		return device
	}
	c.db, c.threats = db, threats
	c.server = &api.Server{DB: db, Enricher: enricher, Processor: processing.NewProcessor(db, enricher, c.options...)}
	c.router = api.NewRouter(c.server)
}

// restart loses everything Core holds in memory.
func (c *core) restart() {
	c.t.Helper()
	if err := c.db.Close(); err != nil {
		c.t.Fatal(err)
	}
	c.start()
}

func send(ctx context.Context, handler http.Handler, method, path, bearer string, headers map[string]string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body)).WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

func (c *core) mustPost(path, credential string, body any) {
	c.t.Helper()
	response := send(c.t.Context(), c.router, http.MethodPost, path, c.tokens[credential], nil, mustJSON(body))
	if response.Code != http.StatusOK && response.Code != http.StatusCreated {
		c.t.Fatalf("setup %s: %d %s", path, response.Code, response.Body)
	}
}

func (c *core) apply(setup Setup) {
	c.t.Helper()
	now := time.Now().UTC()
	indicators := make([]threatintel.Indicator, 0, len(setup.Indicators))
	for _, item := range setup.Indicators {
		indicators = append(indicators, threatintel.Indicator{
			Value: expand(item.Value), Type: item.Type, Source: item.Source, Confidence: 0.9,
			Tags: append([]string{}, item.Tags...), FirstSeen: now, LastSeen: now, TTLHours: 24,
		})
	}
	if len(indicators) > 0 {
		if count, err := c.threats.BulkImport(indicators); err != nil || count != len(indicators) {
			c.t.Fatalf("import indicators: %d of %d, %v", count, len(indicators), err)
		}
	}
	for _, rule := range setup.Allowlist {
		c.mustPost("/api/v1/whitelist", "admin", map[string]any{
			"name": "fixture", "category": "custom", "enabled": true,
			"domain_pattern": expand(rule.Domain + rule.Pattern), "source_ip_pattern": expand(rule.SourceIP),
		})
	}
	for _, rule := range setup.Suppress {
		c.mustPost("/api/v1/suppression", "admin", map[string]any{
			"domain": expand(rule.Domain), "source_ip": expand(rule.SourceIP), "reason": "fixture",
		})
	}

	type sighting struct {
		device Device
		at     int
	}
	var sightings []sighting
	for _, device := range setup.Devices {
		for _, at := range device.Seen {
			sightings = append(sightings, sighting{device, at})
		}
	}
	slices.SortStableFunc(sightings, func(a, b sighting) int { return a.at - b.at })
	for _, seen := range sightings {
		c.mustPost("/api/v1/sensor/devices", firstSensor, map[string]any{
			"sensor_id": firstSensor, "cidr": "192.0.2.0/24", "segment": "default", "scan_time": c.offset(seen.at),
			"hosts": []map[string]any{{"ip_address": expand(seen.device.IP), "mac_address": seen.device.MAC, "status": "up"}},
		})
	}
	for _, device := range setup.Devices {
		var id string
		if err := c.db.QueryRow(`SELECT device_id FROM devices WHERE mac_address = ?`, device.MAC).Scan(&id); err != nil {
			c.t.Fatalf("device %s: %v", device.Name, err)
		}
		c.devices[device.Name] = id
	}
}

// --- Records ---

// record is one fixture event ready to send.
type record struct {
	event    Event
	origin   string
	sensor   string
	body     []byte
	ref      string    // finds the stored row; empty when the record has none
	storedAt time.Time // zero when the time of receipt is expected
}

func (c *core) offset(seconds int) time.Time { return c.base.Add(time.Duration(seconds) * time.Second) }

// Values that may not appear in fixtures. A fixture writes an address as @private-1
// and a name as {{vendor-1}}, or {{vendor-1:host}} for a host below it. The second
// form is the one that the repository sanitation check accepts as a name.
var (
	addresses = map[string][]string{
		"private":  {"192.168.77.10", "192.168.77.20", "10.77.0.30"},
		"resolver": {"8.8.8.8", "1.1.1.1", "9.9.9.9"},
	}
	names = map[string][]string{
		"doh":       {"dns.google", "cloudflare-dns.com"},
		"lookalike": {"dns.google.example", "my-cloudflare-dns.com"},
		"vendor":    {"icloud.com", "plex.direct"}, // names that Core knows as ordinary
	}
	addressRE = regexp.MustCompile(`@([a-z]+)-([0-9]+)`)
	nameRE    = regexp.MustCompile(`\{\{([a-z]+)-([0-9]+)(?::([a-z0-9.-]+))?\}\}`)
)

// expand replaces the placeholders. {{text-65}} is a text of 65 bytes, and
// {{name-254}} is a domain name of 254 bytes. {{highbyte-253}} is a name of 253 bytes
// whose labels are not UTF-8. It arrives with U+FFFD for each of those bytes, so its
// text is about three times as long.
func expand(value string) string {
	value = addressRE.ReplaceAllStringFunc(value, func(token string) string {
		parts := addressRE.FindStringSubmatch(token)
		return pick(addresses[parts[1]], parts[2], token)
	})
	return nameRE.ReplaceAllStringFunc(value, func(token string) string {
		parts := nameRE.FindStringSubmatch(token)
		number, _ := strconv.Atoi(parts[2])
		switch parts[1] {
		case "text":
			return strings.Repeat("x", number)
		case "name", "highbyte":
			const label, tail = 60, ".example"
			head := []byte(strings.Repeat("a", number-len(tail)))
			for i := label; i < len(head)-1; i += label + 1 {
				head[i] = '.'
			}
			if parts[1] == "highbyte" {
				return strings.ReplaceAll(string(head), "a", "\uFFFD") + tail
			}
			return string(head) + tail
		}
		name := pick(names[parts[1]], parts[2], token)
		if parts[3] != "" {
			return parts[3] + "." + name
		}
		return name
	})
}

func pick(values []string, position, token string) string {
	number, _ := strconv.Atoi(position)
	if number < 1 || number > len(values) {
		panic("unknown placeholder " + token)
	}
	return values[number-1]
}

func (r *runner) records(event Event, index int) []record {
	r.t.Helper()
	origin := event.Origin
	if origin == "" {
		origin = r.item.Origin
	}
	raws := []json.RawMessage{event.Record}
	if event.File != "" {
		if !slices.ContainsFunc(r.set.Manifest.External, func(e External) bool { return e.Path == event.File }) {
			r.t.Fatalf("%s is not pinned by the manifest", event.File)
		}
		content, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(event.File)))
		if err != nil {
			r.t.Fatal(err)
		}
		raws = nil
		for line := range bytes.Lines(content) {
			raws = append(raws, bytes.TrimSpace(line))
		}
	}
	offsets := event.At
	if len(offsets) == 0 {
		offsets = []int{0}
	}
	var out []record
	for _, raw := range raws {
		for _, at := range offsets {
			item := record{event: event, origin: origin, sensor: event.Sensor}
			if item.sensor == "" {
				item.sensor = firstSensor
			}
			var fields map[string]any
			if json.Unmarshal([]byte(expand(string(raw))), &fields) != nil || fields == nil {
				item.body = raw // a record that is not an object is sent as it is
				out = append(out, item)
				continue
			}
			complete(origin, fields, r.fixture.Defaults[origin], r.offset(at), event.Pair != nil,
				fmt.Sprintf("%s/%d.%d", r.item.ID, index, len(out)))
			item.body, item.ref = mustJSON(fields), refOf(origin, fields)
			if origin == "sensor_dns" {
				item.ref = item.sensor + "/" + item.ref
			}
			if event.Pair != nil {
				item.body = mustJSON([]any{event.Pair, fields})
			}
			item.storedAt = r.storedAt(event, fields, at)
			out = append(out, item)
		}
	}
	return out
}

// complete adds what the fixture left out: defaults, the time and a reference that
// is kept with the stored event. It then drops the fields set to null.
func complete(origin string, fields, defaults map[string]any, at time.Time, pair bool, ref string) {
	generated := map[string]any{}
	switch origin {
	case "collector":
		generated["event_id"] = ref
		if !pair {
			generated["timestamp"] = at
		}
	case "sensor_dns":
		generated["observation_id"], generated["timestamp"] = ref, at.UnixMilli()
	case "adguard":
		generated["client_info"], generated["time"] = map[string]any{"name": ref}, at
	case "unifi_rest":
		generated["_id"], generated["time"], generated["timestamp"] = ref, at.UnixMilli(), at.Unix()
	}
	for _, source := range []map[string]any{defaults, generated} {
		for key, value := range source {
			if text, ok := value.(string); ok {
				value = expand(text)
			}
			if _, set := fields[key]; !set {
				fields[key] = value
			}
		}
	}
	maps.DeleteFunc(fields, func(_ string, value any) bool { return value == nil })
}

// refOf reads the reference from a record that is sent, or from the metadata of a
// stored event.
func refOf(origin string, fields map[string]any) string {
	key := map[string]string{"collector": "event_id", "sensor_dns": "observation_id", "adguard": "client_name", "unifi_rest": "_id"}[origin]
	if raw, ok := fields["raw_log"].(string); ok && origin == "unifi_rest" {
		fields = nil
		_ = json.Unmarshal([]byte(raw), &fields)
	}
	if info, ok := fields["client_info"].(map[string]any); ok && origin == "adguard" {
		return fmt.Sprint(info["name"])
	}
	if ref, ok := fields[key].(string); ok {
		return strings.TrimSpace(ref)
	}
	return ""
}

func (r *runner) storedAt(event Event, fields map[string]any, at int) time.Time {
	r.t.Helper()
	if event.StoredAt == "received" {
		return time.Time{}
	}
	stated := event.StoredAt
	if stated == "" {
		if text, ok := fields["timestamp"].(string); ok && event.File != "" {
			stated = text
		} else {
			return r.offset(at)
		}
	}
	parsed, err := time.Parse(time.RFC3339Nano, stated)
	if err != nil {
		r.t.Fatalf("stored_at: %v", err)
	}
	return parsed
}

// --- Delivery ---

type delivery struct {
	status     int
	accounting processing.BatchAccounting
}

func (c *core) source(origin, sensor string) string {
	if origin == "sensor_dns" {
		return "sensor:" + sensor
	}
	return origin
}

// request returns the HTTP request for records that Core receives over its API.
func (c *core) request(records []record) (path, credential string, body []byte) {
	bodies := make([][]byte, len(records))
	for i, item := range records {
		bodies[i] = item.body
	}
	list := append(append([]byte("["), bytes.Join(bodies, []byte(","))...), ']')
	if records[0].origin == "sensor_dns" {
		sensor := records[0].sensor
		return "/api/v1/sensor/dns", sensor, slices.Concat([]byte(`{"sensor_id":"`+sensor+`","queries":`), list, []byte("}"))
	}
	return "/api/v1/ingest", "ingest", list
}

// deliver sends records in one request, or one poll, and returns what Core says
// became of them.
func (c *core) deliver(ctx context.Context, records []record) delivery {
	switch records[0].origin {
	case "adguard":
		return c.pollAdGuard(records)
	case "unifi_rest":
		return c.pollUniFi(records)
	}
	path, credential, body := c.request(records)
	response := send(ctx, c.router, http.MethodPost, path, c.tokens[credential], nil, body)
	return c.readResponse(records[0].origin, response.Code, response.Body.Bytes())
}

func (c *core) readResponse(origin string, status int, body []byte) delivery {
	var answer struct {
		Received, Inserted, Duplicates, Rejected, Merged, Failed, Accepted, Truncated int
		Reasons                                                                       map[string]int `json:"reject_reasons"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		c.t.Errorf("response %d is not JSON: %s", status, body)
		return delivery{status: status}
	}
	if status == http.StatusBadRequest {
		// Core counts a request that it cannot take apart as one rejected record.
		return delivery{status, processing.BatchAccounting{Received: 1, Rejected: 1,
			RejectReasons: map[string]int{processing.RejectMalformedRecord: 1}}}
	}
	if origin == "collector" {
		answer.Rejected -= answer.Failed // this response reports failed records as rejected too
	}
	if answer.Accepted != answer.Inserted+answer.Duplicates {
		c.t.Errorf("response accepted %d, but inserted %d and had %d duplicates", answer.Accepted, answer.Inserted, answer.Duplicates)
	}
	return delivery{status, processing.BatchAccounting{
		Received: answer.Received, Inserted: answer.Inserted, Duplicates: answer.Duplicates, Rejected: answer.Rejected,
		Merged: answer.Merged, Failed: answer.Failed, Truncated: answer.Truncated, RejectReasons: answer.Reasons,
	}}
}

func (c *core) counters(source string) store.CollectionCounters {
	c.t.Helper()
	all, err := c.db.ListCollectionCounters(context.Background())
	if err != nil {
		c.t.Fatal(err)
	}
	return all[source]
}

// pollAdGuard runs the poller once against a query log with these records. The
// poller has no response, so its accounting is what it added to the counters.
func (c *core) pollAdGuard(records []record) delivery {
	c.t.Helper()
	newestFirst := make([]json.RawMessage, len(records))
	for i, item := range records {
		newestFirst[len(records)-1-i] = item.body
	}
	page := mustJSON(map[string]any{"data": newestFirst, "oldest": ""})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(page) }))
	defer upstream.Close()
	before := c.counters("adguard")
	poller := dnspoller.NewAdGuardPoller(dnspoller.NewAdGuardHTTPClient(upstream.URL, "", ""), c.db,
		c.server.Processor, api.NewActivityLog(10), time.Hour)
	poller.Start() // polls at once
	poller.Stop()  // waits for that poll
	after := c.counters("adguard")
	accounting := processing.BatchAccounting{
		Received: int(after.Received - before.Received), Inserted: int(after.Inserted - before.Inserted),
		Duplicates: int(after.Duplicates - before.Duplicates), Failed: int(after.Failed - before.Failed),
	}
	accounting.Reject(after.LastRejectReason, int(after.Rejected-before.Rejected))
	return delivery{http.StatusOK, accounting}
}

// pollUniFi runs the UniFi connector and its manager against a controller that
// reports these records. The sink is the one that cmd/vedetta installs.
func (c *core) pollUniFi(records []record) delivery {
	c.t.Helper()
	var alerts, alarms []json.RawMessage
	for _, item := range records {
		if bytes.Contains(item.body, []byte(`"alarm":`)) {
			alarms = append(alarms, item.body)
		} else {
			alerts = append(alerts, item.body)
		}
	}
	controller := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		data := []json.RawMessage{}
		switch {
		case strings.HasSuffix(request.URL.Path, "/stat/event"):
			data = append(data, alerts...)
		case strings.HasSuffix(request.URL.Path, "/stat/alarm"):
			data = append(data, alarms...)
		}
		_, _ = w.Write(mustJSON(map[string]any{"data": data}))
	}))
	defer controller.Close()
	address, _ := url.Parse(controller.URL)
	host, port, _ := net.SplitHostPort(address.Host)
	portNumber, _ := strconv.Atoi(port)

	accounted := make(chan processing.BatchAccounting, 1)
	var once sync.Once
	manager := firewall.NewManager(func(events []models.Event) error {
		once.Do(func() {
			envelopes := make([]processing.IngressEnvelope, len(events))
			for i, event := range events {
				envelopes[i] = processing.IngressEnvelope{Event: event, Origin: "unifi_rest", ReceivedAt: time.Now().UTC()}
			}
			accounted <- processing.AccountResults(c.server.Processor.ProcessBatch(context.Background(), envelopes))
		})
		return nil
	})
	config := firewall.ConnectorConfig{Name: "unifi", Type: "unifi", Host: host, Port: portNumber, APIKey: "placeholder",
		TLSSkipVerify: true, PollInterval: 5 * time.Millisecond, Enabled: true}
	manager.Register(config, firewall.NewUniFiConnector(config))
	if err := manager.Start(); err != nil {
		c.t.Fatal(err)
	}
	defer manager.Stop()
	select {
	case accounting := <-accounted:
		return delivery{http.StatusOK, accounting}
	case <-time.After(20 * time.Second):
		c.t.Fatal("the UniFi connector delivered nothing")
		return delivery{}
	}
}

func mustJSON(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}

// --- Stored rows ---

type storedRow struct {
	id, origin, sensorID, sourceIP, sourceHash, deviceID, domain string
	timestamp                                                    time.Time
	metadata                                                     map[string]any
	columns                                                      map[string]any
}

// storedRows returns every event, grouped by reference.
func (c *core) storedRows() map[string][]storedRow {
	c.t.Helper()
	rows, err := c.db.Query(`SELECT * FROM events`)
	if err != nil {
		c.t.Fatal(err)
	}
	defer rows.Close()
	names, err := rows.Columns()
	if err != nil {
		c.t.Fatal(err)
	}
	out := map[string][]storedRow{}
	for rows.Next() {
		values, targets := make([]any, len(names)), make([]any, len(names))
		for i := range values {
			targets[i] = &values[i]
		}
		if err := rows.Scan(targets...); err != nil {
			c.t.Fatal(err)
		}
		row := storedRow{columns: map[string]any{}}
		for i, name := range names {
			if raw, ok := values[i].([]byte); ok {
				values[i] = string(raw)
			}
			row.columns[name] = values[i]
		}
		text := func(name string) string { value, _ := row.columns[name].(string); return value }
		row.id, row.origin, row.sensorID, row.deviceID = text("event_id"), text("origin"), text("sensor_id"), text("device_id")
		row.sourceIP, row.sourceHash, row.domain = text("source_ip"), text("source_hash"), text("domain")
		row.timestamp, _ = row.columns["timestamp"].(time.Time)
		if err := json.Unmarshal([]byte(text("metadata")), &row.metadata); err != nil {
			c.t.Fatalf("event %s has unreadable metadata: %v", row.id, err)
		}
		ref := row.ref()
		out[ref] = append(out[ref], row)
	}
	if err := rows.Err(); err != nil {
		c.t.Fatal(err)
	}
	return out
}

func (row storedRow) ref() string {
	ref := refOf(row.origin, row.metadata)
	if row.origin == "sensor_dns" {
		return row.sensorID + "/" + ref
	}
	return ref
}

// value looks up a column, or a dotted path into the metadata.
func (row storedRow) value(name string) any {
	if value, ok := row.columns[name]; ok {
		if text, isText := value.(string); isText && name == "tags" {
			var tags []any
			_ = json.Unmarshal([]byte(text), &tags)
			return tags
		}
		return value
	}
	var value any = row.metadata
	for _, key := range strings.Split(name, ".") {
		object, _ := value.(map[string]any)
		value = object[key]
	}
	return value
}
