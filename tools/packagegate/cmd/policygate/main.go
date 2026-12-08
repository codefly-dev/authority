// Command policygate fails a build when a published method of a module
// declares no method policy, or two. It reads what a host is delivered: the
// module's package manifest, its contract catalog and the contracts they name
// (run `codefly generate contracts` first; the package gate's own test holds
// the contracts to the sources).
//
//	go run ./cmd/policygate <module directory>...
//
// It holds the package to publishing what it reads: a module a run admits
// with no package manifest, a catalog that is not the manifest's, and a
// contract the catalog's digest does not match are each refused, and a method
// of a served service is read whether the catalog records it or not. It does
// not compare the contracts with the services' sources; the package gate's
// test (TestModules) does, and a build runs both.
//
// It exits 0 when no method a host receives declares no policy and none
// declares two, 1 naming each method that does, and 2 when it was given
// nothing to read. A service that stands in for a host (the local authority)
// is not held to declaring: a host that implements its interfaces never runs
// it behind a hop. It is still refused a declaration that says two things.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/codefly-dev/authority/tools/packagegate"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(modules []string, out, problems io.Writer) int {
	if len(modules) == 0 {
		fmt.Fprintln(problems, "usage: policygate <module directory>...")
		return 2
	}
	code := 0
	for _, dir := range modules {
		if _, err := os.Stat(dir); err != nil {
			fmt.Fprintf(problems, "%s: %v\n", dir, err)
			return 2
		}
		if err := packagegate.Policies(dir); err != nil {
			fmt.Fprintf(problems, "%s: %v\n", dir, err)
			code = 1
			continue
		}
		fmt.Fprintf(out, "%s: no published method a host receives declares no policy, and none declares two\n", dir)
	}
	return code
}
