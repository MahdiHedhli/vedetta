// Command regen rewrites the fixture manifest of the validation package after an
// intended fixture change. Run it from backend/: go run ./internal/validation/regen
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/vedetta-network/vedetta/backend/internal/validation"
)

func main() {
	dir := filepath.Join("internal", "validation", "testdata")
	manifest, err := validation.Regenerate(dir, "..")
	if err != nil {
		fmt.Fprintln(os.Stderr, "regen:", err)
		os.Exit(1)
	}
	fmt.Printf("%d cases in %d suites\n", manifest.TotalCases, len(manifest.Suites))
}
