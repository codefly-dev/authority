package main

import (
	"bytes"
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
	// The contract a host is delivered: an operation with no policy. The
	// command reads the contracts as they are and does not re-derive them.
	contract := filepath.Join(dir, "contracts", "api", "hop", "http", "openapi.json")
	data, err := os.ReadFile(contract)
	if err != nil {
		t.Fatal(err)
	}
	extra := strings.Replace(string(data), `"paths": {`, `"paths": {"/extra": {"get": {"operationId": "extra"}},`, 1)
	if err := os.WriteFile(contract, []byte(extra), 0o644); err != nil {
		t.Fatal(err)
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
