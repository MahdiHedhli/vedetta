package validation

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// miniature writes a small valid fixture set and returns its directories.
func miniature(t *testing.T) (dir, root string) {
	t.Helper()
	root = t.TempDir()
	dir = filepath.Join(root, "testdata")
	event := func(id, class string) Case {
		return Case{ID: id, Class: class, Origin: "sensor_dns", Events: []Event{{Record: json.RawMessage(`{}`), Want: []string{"inserted"}}},
			Expect: Expect{Inserted: 1, Findings: []Finding{}}}
	}
	fixture := Fixture{Schema: Schema, Suite: "detector.mini", Cases: []Case{event("mini.yes", ControlPositive), event("mini.no", ControlNegative)}}
	for _, class := range Classes {
		fixture.Cases = append(fixture.Cases, event("mini."+class, class))
	}
	manifest := Manifest{Schema: Schema, External: []External{{Path: "input.log"}}, Programs: []Program{{ID: "program", Path: "program.lua", MinPasses: 1}}}
	put(t, filepath.Join(dir, "detectors", "mini.json"), mustJSON(fixture))
	put(t, filepath.Join(dir, manifestName), mustJSON(manifest))
	put(t, filepath.Join(root, "input.log"), []byte("one\ntwo\n"))
	put(t, filepath.Join(root, "program.lua"), []byte("print('ok')\n"))
	if _, err := Regenerate(dir, root); err != nil {
		t.Fatal(err)
	}
	return dir, root
}

func put(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func edit[T any](t *testing.T, path string, change func(*T)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var value T
	if err := json.Unmarshal(raw, &value); err != nil {
		t.Fatal(err)
	}
	change(&value)
	put(t, path, mustJSON(value))
}

// TestLoadFailsClosed breaks a valid set in every way that validation must notice.
func TestLoadFailsClosed(t *testing.T) {
	manifest := func(change func(*Manifest)) func(*testing.T, string, string) {
		return func(t *testing.T, dir, _ string) { edit(t, filepath.Join(dir, manifestName), change) }
	}
	// fixture changes are recorded in the manifest, so that only the change itself
	// can be what is refused.
	fixture := func(change func(*Fixture)) func(*testing.T, string, string) {
		return func(t *testing.T, dir, root string) {
			edit(t, filepath.Join(dir, "detectors", "mini.json"), change)
			_, _ = Regenerate(dir, root)
		}
	}
	for _, test := range []struct {
		name, problem string
		damage        func(t *testing.T, dir, root string)
	}{
		{"missing manifest", "no such file", func(t *testing.T, dir, _ string) { remove(t, filepath.Join(dir, manifestName)) }},
		{"empty manifest", "is empty", func(t *testing.T, dir, _ string) { put(t, filepath.Join(dir, manifestName), []byte("\n")) }},
		{"manifest without suites", "lists no suites", manifest(func(m *Manifest) { m.Suites = nil })},
		{"unknown manifest field", "unknown field", func(t *testing.T, dir, _ string) {
			edit(t, filepath.Join(dir, manifestName), func(m *map[string]any) { (*m)["optional"] = true })
		}},
		{"missing fixture", "no such file", func(t *testing.T, dir, _ string) { remove(t, filepath.Join(dir, "detectors", "mini.json")) }},
		{"empty fixture", "is empty", func(t *testing.T, dir, _ string) { put(t, filepath.Join(dir, "detectors", "mini.json"), nil) }},
		{"changed fixture", "sha256 is", func(t *testing.T, dir, _ string) {
			edit(t, filepath.Join(dir, "detectors", "mini.json"), func(f *Fixture) { f.Cases[0].Note = "changed" })
		}},
		{"unlisted fixture", "not in the manifest", func(t *testing.T, dir, _ string) { put(t, filepath.Join(dir, "detectors", "extra.json"), []byte("{}")) }},
		{"case count", "manifest has 9", manifest(func(m *Manifest) { m.Suites[0].Cases++ })},
		{"case total", "manifest total is 9", manifest(func(m *Manifest) { m.TotalCases++ })},
		{"controls", "controls are", manifest(func(m *Manifest) { m.Suites[0].Controls = nil })},
		{"repeated suite", "listed twice", manifest(func(m *Manifest) { m.Suites = append(m.Suites, m.Suites[0]) })},
		{"external hash", "input.log: sha256", func(t *testing.T, _, root string) { put(t, filepath.Join(root, "input.log"), []byte("one\n2\n")) }},
		{"external lines", "with 3", manifest(func(m *Manifest) { m.External[0].Lines++ })},
		{"missing external input", "no such file", func(t *testing.T, _, root string) { remove(t, filepath.Join(root, "input.log")) }},
		{"missing program", "no such file", func(t *testing.T, _, root string) { remove(t, filepath.Join(root, "program.lua")) }},
		{"program without passes", "requires no passes", manifest(func(m *Manifest) { m.Programs[0].MinPasses = 0 })},
		{"missing class", "has no near_match case", fixture(func(f *Fixture) {
			f.Cases = slices.DeleteFunc(f.Cases, func(c Case) bool { return c.Class == "near_match" })
		})},
		{"no positive control", "has no control_positive case", fixture(func(f *Fixture) { f.Cases[0].Class = "positive" })},
		{"unknown class", "unknown class", fixture(func(f *Fixture) { f.Cases[0].Class = "sometimes" })},
		{"repeated case", "is listed twice", fixture(func(f *Fixture) { f.Cases = append(f.Cases, f.Cases[0]) })},
		{"no cases", "has 0 cases", fixture(func(f *Fixture) { f.Cases = nil })},
		{"no events", "needs an id", fixture(func(f *Fixture) { f.Cases[0].Events = nil })},
		{"unstated disposition", "does not state a disposition", fixture(func(f *Fixture) { f.Cases[0].Events[0].Want = nil })},
		{"unknown disposition", "unknown disposition", fixture(func(f *Fixture) { f.Cases[0].Events[0].Want = []string{"lost"} })},
		{"rejection without a reason", "unknown disposition", fixture(func(f *Fixture) { f.Cases[0].Events[0].Want = []string{"rejected"} })},
		{"events against total", "but the case expects", fixture(func(f *Fixture) { f.Cases[0].Expect.Inserted = 2 })},
		{"unstated findings", "must state its findings", fixture(func(f *Fixture) { f.Cases[0].Expect.Findings = nil })},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir, root := miniature(t)
			test.damage(t, dir, root)
			if _, err := Load(dir, root); err == nil || !strings.Contains(err.Error(), test.problem) {
				t.Fatalf("Load = %v, want an error with %q", err, test.problem)
			}
		})
	}
}

func remove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

// TestEveryDetectorHasASuite reads the detector names from the code that creates
// evidence, so that a new detector cannot be left out here.
func TestEveryDetectorHasASuite(t *testing.T) {
	source, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "processing", "evidence.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	detectors := map[string]bool{}
	add := func(value ast.Expr) {
		if literal, ok := value.(*ast.BasicLit); ok && literal.Kind == token.STRING {
			name, _ := strconv.Unquote(literal.Value)
			detectors["detector."+name] = true
		}
	}
	ast.Inspect(source, func(node ast.Node) bool {
		switch node := node.(type) {
		case *ast.KeyValueExpr: // Detector: "name"
			if key, ok := node.Key.(*ast.Ident); ok && key.Name == "Detector" {
				add(node.Value)
			}
		case *ast.CompositeLit: // the definitions table, {tags, "name", ...}
			if node.Type == nil && len(node.Elts) > 1 {
				if _, ok := node.Elts[0].(*ast.CompositeLit); ok {
					add(node.Elts[1])
				}
			}
		}
		return true
	})
	set, err := Load("testdata", repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	suites := map[string]bool{}
	for _, suite := range set.Manifest.Suites {
		if strings.HasPrefix(suite.ID, detectorPrefix) {
			suites[suite.ID] = true
		}
	}
	if len(detectors) == 0 || !maps.Equal(detectors, suites) {
		t.Fatalf("detectors in evidence.go %v, suites %v", slices.Sorted(maps.Keys(detectors)), slices.Sorted(maps.Keys(suites)))
	}
}
