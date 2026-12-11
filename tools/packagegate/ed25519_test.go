package packagegate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Ed25519 is verified through one checked function per language, and by
// nothing else: ed25519strict.Verify in Go, ed25519_strict.verify in Python,
// strictVerify in TypeScript. Each refuses a key or an R of small order, a
// point spelled a second way and an S not below the group order, which the
// libraries under them answer differently (docs/generated-input-testing.md).
// A call to a library's own verification anywhere else in shipped code is a
// verifier the strict rule does not reach, and fails here. Tests are free to
// call the libraries: that is how they show what a library accepts alone.
func TestEd25519IsVerifiedThroughOneCheckedFunctionPerLanguage(t *testing.T) {
	root := filepath.Join("..", "..")
	only := map[string]bool{
		"libraries/delivery/go/ed25519strict/strict.go":                        true,
		"libraries/authority-client/python/authority_client/ed25519_strict.py": true,
		"libraries/authority-client/typescript/ed25519-strict.ts":              true,
	}
	rules := map[string]*regexp.Regexp{
		".go": regexp.MustCompile(`\bed25519\.Verify(WithOptions)?\(`),
		".py": regexp.MustCompile(`\bEd25519PublicKey\b`),
		".ts": regexp.MustCompile(`\b(createPublicKey|verify)\b[^;]*from "node:crypto"|\bsubtle\.verify\b`),
	}
	seen := map[string]bool{}
	for _, path := range tracked(t, root) {
		rule := rules[filepath.Ext(path)]
		base := filepath.Base(path)
		switch {
		case rule == nil, strings.HasSuffix(base, "_test.go"), strings.HasSuffix(base, ".test.ts"), strings.HasSuffix(base, ".d.ts"),
			strings.Contains(path, "/tests/"), strings.Contains(path, "/testdata/"), strings.HasPrefix(base, "test_"), base == "conftest.py":
			continue
		}
		content, err := os.ReadFile(filepath.Join(root, path))
		if err != nil {
			if os.IsNotExist(err) {
				continue // tracked and deleted in this checkout
			}
			t.Fatal(err)
		}
		found := rule.Match(content)
		if only[path] {
			seen[path] = found
			continue
		}
		if found {
			t.Errorf("%s verifies Ed25519 with the library directly (%s): route it through the checked function of its language", path, rule)
		}
	}
	for path := range only {
		if !seen[path] {
			t.Errorf("%s is named as the one place its language verifies Ed25519, and it does not: the gate is looking for the wrong thing", path)
		}
	}
}
