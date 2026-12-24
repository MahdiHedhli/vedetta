// Package validation holds the fixtures that show Core accounts for every event
// and that each detector works, and the rules for trusting those fixtures.
//
// The tests in this package replay the fixtures through the real router, processor
// and a SQLite file built from the migrations. testdata/manifest.json pins every
// fixture by hash and case count. After an intended fixture change run, from
// backend/:
//
//	go run ./internal/validation/regen
//
// CI never runs that command. It compares, so a changed fixture has to be reviewed
// together with its manifest entry.
package validation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	// Schema is the version of the manifest, fixture and report formats.
	Schema = 1

	manifestName   = "manifest.json"
	detectorPrefix = "detector."
)

// Classes are the case classes a detector suite must have, without the controls.
var Classes = []string{"positive", "negative", "near_match", "benign", "allowlist", "suppression"}

const (
	ControlPositive = "control_positive"
	ControlNegative = "control_negative"
)

type Manifest struct {
	Schema     int        `json:"schema"`
	TotalCases int        `json:"total_cases"`
	Suites     []Suite    `json:"suites"`
	External   []External `json:"external"`
	Programs   []Program  `json:"programs"`
}

type Suite struct {
	ID       string   `json:"id"`
	File     string   `json:"file"` // relative to testdata/
	SHA256   string   `json:"sha256"`
	Cases    int      `json:"cases"`
	Controls []string `json:"controls"`
}

// External is an input kept elsewhere; Path is relative to the repository root.
type External struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Lines  int    `json:"lines"`
}

// Program is a test program outside Go whose output the report gate checks.
type Program struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	MinPasses int    `json:"min_passes"`
}

type Fixture struct {
	Schema int    `json:"schema"`
	Suite  string `json:"suite"`
	// Recent places the events ten days back instead of at a fixed date. Core takes
	// a device report that is more than 90 days old for the work of a broken clock.
	Recent bool `json:"recent,omitempty"`
	// Defaults completes every record of an origin. A null in a record removes the
	// field, which is how a case leaves one out.
	Defaults map[string]map[string]any `json:"defaults,omitempty"`
	Cases    []Case                    `json:"cases"`
}

type Case struct {
	ID     string `json:"id"`
	Class  string `json:"class"`
	Origin string `json:"origin"`
	Note   string `json:"note,omitempty"`
	// Driver names what happens around and between deliveries. The default only
	// delivers the events in order.
	Driver string  `json:"driver,omitempty"`
	Setup  Setup   `json:"setup,omitzero"`
	Events []Event `json:"events"`
	Expect Expect  `json:"expect"`
}

// Setup is applied through the API before the first event.
type Setup struct {
	Indicators []Indicator `json:"indicators,omitempty"`
	Allowlist  []Rule      `json:"allowlist,omitempty"`
	Suppress   []Rule      `json:"suppress,omitempty"`
	Devices    []Device    `json:"devices,omitempty"`
}

type Indicator struct {
	Value  string   `json:"value"`
	Type   string   `json:"type"`
	Source string   `json:"source"`
	Tags   []string `json:"tags,omitempty"`
}

type Rule struct {
	Domain   string `json:"domain,omitempty"`
	Pattern  string `json:"pattern,omitempty"` // allowlist only: a domain with wildcards, instead of Domain
	SourceIP string `json:"source_ip,omitempty"`
}

// Device is reported by the sensor at each offset in Seen.
type Device struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Seen []int  `json:"seen"`
}

type Event struct {
	Origin string `json:"origin,omitempty"` // default: the case's origin
	Sensor string `json:"sensor,omitempty"` // default: the first sensor
	// At lists offsets in seconds from the base time, one event for each.
	At []int `json:"at,omitempty"`
	// Batch puts neighbouring events with the same value into one request.
	Batch string `json:"batch,omitempty"`
	// Cut sends the named batch with its body ending in the middle of a record.
	Cut string `json:"cut,omitempty"`
	// Pair is a Fluent Bit record time; the event is sent as [Pair, Record].
	Pair json.RawMessage `json:"pair,omitempty"`
	// File sends every line of an external input as one record.
	File   string          `json:"file,omitempty"`
	Record json.RawMessage `json:"record,omitempty"`

	// Want is the disposition of each delivery of this event, in order. A
	// rejection names its reason, for example "rejected:missing_client".
	Want []string `json:"want"`
	// Owner is the name of the device the event must belong to, or "" for none.
	Owner string `json:"owner,omitempty"`
	// StoredAt is needed when the stored time is not the event's own time:
	// "received", or an RFC 3339 time.
	StoredAt string `json:"stored_at,omitempty"`
	// Stored lists further columns of the stored row, or paths into its metadata.
	Stored map[string]any `json:"stored,omitempty"`
}

// Expect is complete: anything found beyond it fails the case.
type Expect struct {
	Inserted  int       `json:"inserted"`
	Duplicate int       `json:"duplicate"`
	Rejected  int       `json:"rejected"`
	Merged    int       `json:"merged,omitempty"`
	Failed    int       `json:"failed,omitempty"`
	Evidence  []Finding `json:"evidence,omitempty"`
	Findings  []Finding `json:"findings"`
	// Health is the state of a source in detection health after the last delivery.
	Health map[string]string `json:"health,omitempty"`
}

type Finding struct {
	Detector string `json:"detector"`
	Count    int    `json:"count"`
	// Suppressed and Occurrences apply to findings only. Occurrences is the number
	// of events behind them and is not checked when it is zero.
	Suppressed  bool `json:"suppressed,omitempty"`
	Occurrences int  `json:"occurrences,omitempty"`
}

type Dispositions struct {
	Inserted  int `json:"inserted"`
	Duplicate int `json:"duplicate"`
	Rejected  int `json:"rejected"`
	Merged    int `json:"merged"`
	Failed    int `json:"failed"`
}

func (d Dispositions) Total() int {
	return d.Inserted + d.Duplicate + d.Rejected + d.Merged + d.Failed
}

func (e Expect) Dispositions() Dispositions {
	return Dispositions{Inserted: e.Inserted, Duplicate: e.Duplicate, Rejected: e.Rejected, Merged: e.Merged, Failed: e.Failed}
}

// Report lists the cases that ran.
type Report struct {
	Schema         int          `json:"schema"`
	ManifestSHA256 string       `json:"manifest_sha256"`
	Cases          []CaseReport `json:"cases"`
}

type CaseReport struct {
	ID           string       `json:"id"`
	Suite        string       `json:"suite"`
	Status       string       `json:"status"`
	EventsSent   int          `json:"events_sent"`
	Dispositions Dispositions `json:"dispositions"`
}

// Set is a manifest whose fixtures have been checked against it.
type Set struct {
	Manifest       Manifest
	ManifestSHA256 string
	Fixtures       []Fixture // in manifest order
}

// Load reads the manifest in dir and everything it pins, and returns every
// difference it finds. A Set with an error must not be used.
func Load(dir, repoRoot string) (Set, error) {
	var set Set
	raw, err := readNonEmpty(filepath.Join(dir, manifestName))
	if err != nil {
		return set, err
	}
	if err := decodeStrict(raw, &set.Manifest); err != nil {
		return set, fmt.Errorf("%s: %w", manifestName, err)
	}
	set.ManifestSHA256 = digest(raw)

	var problems []error
	fail := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	if set.Manifest.Schema != Schema {
		fail("manifest schema is %d, want %d", set.Manifest.Schema, Schema)
	}
	if len(set.Manifest.Suites) == 0 || len(set.Manifest.External) == 0 || len(set.Manifest.Programs) == 0 {
		fail("manifest lists no suites, external inputs or programs")
	}

	listed := map[string]bool{manifestName: true}
	suites, cases := map[string]bool{}, map[string]bool{}
	total := 0
	for _, suite := range set.Manifest.Suites {
		if suites[suite.ID] || listed[suite.File] {
			fail("suite %s or its file %s is listed twice", suite.ID, suite.File)
		}
		suites[suite.ID], listed[suite.File] = true, true
		fixture, hash, err := readFixture(filepath.Join(dir, filepath.FromSlash(suite.File)))
		if err != nil {
			problems = append(problems, err)
			continue
		}
		if hash != suite.SHA256 {
			fail("%s: sha256 is %s, manifest has %s", suite.File, hash, suite.SHA256)
		}
		if len(fixture.Cases) != suite.Cases || len(fixture.Cases) == 0 {
			fail("%s: has %d cases, manifest has %d", suite.File, len(fixture.Cases), suite.Cases)
		}
		if fixture.Suite != suite.ID {
			fail("%s: is suite %q, manifest has %q", suite.File, fixture.Suite, suite.ID)
		}
		if !slices.Equal(fixture.controls(), suite.Controls) {
			fail("%s: controls are %v, manifest has %v", suite.File, fixture.controls(), suite.Controls)
		}
		if err := fixture.check(); err != nil {
			fail("%s: %w", suite.File, err)
		}
		for _, item := range fixture.Cases {
			if cases[item.ID] {
				fail("case %s is listed twice", item.ID)
			}
			cases[item.ID] = true
		}
		total += len(fixture.Cases)
		set.Fixtures = append(set.Fixtures, fixture)
	}
	if total != set.Manifest.TotalCases || total == 0 {
		fail("fixtures have %d cases, manifest total is %d", total, set.Manifest.TotalCases)
	}

	onDisk, err := fixtureFiles(dir)
	if err != nil {
		return set, err
	}
	for _, name := range onDisk {
		if !listed[name] {
			fail("%s is not in the manifest", name)
		}
	}
	for _, external := range set.Manifest.External {
		hash, lines, err := measureExternal(repoRoot, external.Path)
		if err != nil {
			problems = append(problems, err)
		} else if hash != external.SHA256 || lines != external.Lines {
			fail("%s: sha256 %s with %d lines, manifest has %s with %d", external.Path, hash, lines, external.SHA256, external.Lines)
		}
	}
	for _, program := range set.Manifest.Programs {
		if _, err := readNonEmpty(filepath.Join(repoRoot, filepath.FromSlash(program.Path))); err != nil {
			problems = append(problems, err)
		}
		if program.MinPasses < 1 {
			fail("program %s requires no passes", program.ID)
		}
	}
	return set, errors.Join(problems...)
}

// Regenerate writes a manifest for the fixtures in dir. Which external inputs and
// programs are pinned is decided by hand and kept.
func Regenerate(dir, repoRoot string) (Manifest, error) {
	path := filepath.Join(dir, manifestName)
	raw, err := readNonEmpty(path)
	if err != nil {
		return Manifest{}, err
	}
	var manifest Manifest
	if err := decodeStrict(raw, &manifest); err != nil {
		return manifest, err
	}
	manifest.Schema, manifest.TotalCases, manifest.Suites = Schema, 0, nil
	files, err := fixtureFiles(dir)
	if err != nil {
		return manifest, err
	}
	for _, name := range files {
		if name == manifestName {
			continue
		}
		fixture, hash, err := readFixture(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			return manifest, err
		}
		manifest.TotalCases += len(fixture.Cases)
		manifest.Suites = append(manifest.Suites, Suite{
			ID: fixture.Suite, File: name, SHA256: hash, Cases: len(fixture.Cases), Controls: fixture.controls(),
		})
	}
	for i := range manifest.External {
		external := &manifest.External[i]
		if external.SHA256, external.Lines, err = measureExternal(repoRoot, external.Path); err != nil {
			return manifest, err
		}
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return manifest, err
	}
	if err := os.WriteFile(path, append(encoded, '\n'), 0o644); err != nil {
		return manifest, err
	}
	_, err = Load(dir, repoRoot)
	return manifest, err
}

func (f Fixture) controls() []string {
	controls := []string{}
	for _, item := range f.Cases {
		if item.Class == ControlPositive || item.Class == ControlNegative {
			controls = append(controls, item.ID)
		}
	}
	return controls
}

func (f Fixture) check() error {
	var problems []error
	if f.Schema != Schema {
		problems = append(problems, fmt.Errorf("schema is %d, want %d", f.Schema, Schema))
	}
	classes := map[string]int{}
	for _, item := range f.Cases {
		classes[item.Class]++
		if item.Class != ControlPositive && item.Class != ControlNegative && !slices.Contains(Classes, item.Class) {
			problems = append(problems, fmt.Errorf("case %s has unknown class %q", item.ID, item.Class))
		}
		if err := item.check(); err != nil {
			problems = append(problems, fmt.Errorf("case %q: %w", item.ID, err))
		}
	}
	required := []string{ControlPositive, ControlNegative}
	if strings.HasPrefix(f.Suite, detectorPrefix) {
		required = append(required, Classes...)
	}
	for _, class := range required {
		if classes[class] == 0 {
			problems = append(problems, fmt.Errorf("suite %s has no %s case", f.Suite, class))
		}
	}
	return errors.Join(problems...)
}

// check makes a case state its result twice, per event and in total.
func (c Case) check() error {
	if c.ID == "" || c.Origin == "" || len(c.Events) == 0 {
		return errors.New("needs an id, an origin and events")
	}
	if c.Expect.Findings == nil {
		return errors.New("must state its findings, also when there are none")
	}
	var sum Dispositions
	counted := true
	for i, event := range c.Events {
		if len(event.Want) != len(c.Events[0].Want) || len(event.Want) == 0 {
			return fmt.Errorf("event %d does not state a disposition for every delivery", i)
		}
		if event.File != "" {
			counted = false // the number of records is known once the file is read
		}
		for _, want := range event.Want {
			if err := sum.Add(want, max(len(event.At), 1)); err != nil {
				return fmt.Errorf("event %d: %w", i, err)
			}
		}
	}
	if c.Expect.Dispositions().Total() == 0 || (counted && sum != c.Expect.Dispositions()) {
		return fmt.Errorf("events add up to %+v, but the case expects %+v", sum, c.Expect.Dispositions())
	}
	return nil
}

// Add counts one wanted disposition, written as in Event.Want.
func (d *Dispositions) Add(want string, count int) error {
	kind, reason, hasReason := strings.Cut(want, ":")
	switch {
	case kind == "rejected" && reason != "":
		d.Rejected += count
	case hasReason:
		return fmt.Errorf("%q must not have a reason", want)
	case kind == "inserted":
		d.Inserted += count
	case kind == "duplicate":
		d.Duplicate += count
	case kind == "merged":
		d.Merged += count
	case kind == "failed":
		d.Failed += count
	default:
		return fmt.Errorf("unknown disposition %q", want)
	}
	return nil
}

func readFixture(path string) (Fixture, string, error) {
	var fixture Fixture
	raw, err := readNonEmpty(path)
	if err != nil {
		return fixture, "", err
	}
	if err := decodeStrict(raw, &fixture); err != nil {
		return fixture, "", fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return fixture, digest(raw), nil
}

func fixtureFiles(dir string) ([]string, error) {
	var names []string
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		name, err := filepath.Rel(dir, path)
		names = append(names, filepath.ToSlash(name))
		return err
	})
	return names, err
}

func measureExternal(repoRoot, path string) (string, int, error) {
	// An external input may be empty, if the manifest says so with zero lines.
	raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(path)))
	if err != nil {
		return "", 0, err
	}
	lines := bytes.Count(raw, []byte("\n"))
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		lines++
	}
	return digest(raw), lines, nil
}

func readNonEmpty(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return raw, nil
}

func decodeStrict(raw []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("has data after the first value")
	}
	return nil
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
