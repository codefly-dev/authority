package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The command passes this repository's modules, fails a module with an
// unmarked route naming it, and refuses to run on nothing.
func TestTheCommandFailsABuildOnAMethodWithNoPolicy(t *testing.T) {
	modules := filepath.Join("..", "..", "..", "..", "modules")
	var out, problems bytes.Buffer
	if code := run([]string{filepath.Join(modules, "authority"), filepath.Join(modules, "console")}, &out, &problems); code != 0 {
		t.Fatalf("exit %d on the repository's modules: %s", code, problems.String())
	}
	if strings.Count(out.String(), "\n") != 2 {
		t.Fatalf("one line per module, got %q", out.String())
	}

	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(modules, "authority"))); err != nil {
		t.Fatal(err)
	}
	// The contract a host is delivered: an operation with no policy. Edited
	// with its digest left behind, the package is refused as it is; with the
	// digest moved, as `codefly generate contracts` moves it, the operation
	// is named. The command does not compare the contract with the sources.
	contract := filepath.Join(dir, "contracts", "api", "hop", "http", "openapi.json")
	data, err := os.ReadFile(contract)
	if err != nil {
		t.Fatal(err)
	}
	extra := []byte(strings.Replace(string(data), `"paths": {`, `"paths": {"/extra": {"get": {"operationId": "extra"}},`, 1))
	if err := os.WriteFile(contract, extra, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{dir}, &out, &problems); code != 1 || !strings.Contains(problems.String(), "does not match catalog digest") {
		t.Fatalf("exit %d, %q; want 1 naming the digest", code, problems.String())
	}
	digest := func(b []byte) string { sum := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(sum[:]) }
	for _, file := range []string{filepath.Join(dir, "module.package.codefly.yaml"), filepath.Join(dir, "contracts", "api", "catalog.codefly.json")} {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(strings.ReplaceAll(string(content), digest(data), digest(extra))), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out.Reset()
	problems.Reset()
	if code := run([]string{dir}, &out, &problems); code != 1 || !strings.Contains(problems.String(), "hop: GET /extra") {
		t.Fatalf("exit %d, %q; want 1 naming hop: GET /extra", code, problems.String())
	}
	for name, args := range map[string][]string{"no module": nil, "a directory that does not exist": {filepath.Join(dir, "absent")}} {
		if code := run(args, &out, &problems); code != 2 {
			t.Fatalf("%s: exit %d, want 2", name, code)
		}
	}
}
