// Command releaseorder writes the release order the README states from the
// one docs/release-order.json records, between the README's two markers
// (packagegate.ReleaseOrderBegin, ReleaseOrderEnd). The package gate's test
// (TestTheReadmeStatesTheRecordedReleaseOrder) holds the README to exactly
// that text, so a change to the record is followed by:
//
//	cd tools/packagegate && go run ./cmd/releaseorder -write
//
// With no flag it prints the block and changes nothing. root is the
// repository's root, ../.. by default.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/codefly-dev/authority/tools/packagegate"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, out, problems io.Writer) int {
	flags := flag.NewFlagSet("releaseorder", flag.ContinueOnError)
	flags.SetOutput(problems)
	write := flags.Bool("write", false, "write the block into the README")
	root := flags.String("root", filepath.Join("..", ".."), "the repository's root")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if !*write {
		libraries, err := packagegate.ReadReleaseOrder(*root)
		if err != nil {
			fmt.Fprintln(problems, err)
			return 1
		}
		fmt.Fprint(out, packagegate.RenderReleaseOrder(libraries))
		return 0
	}
	changed, err := packagegate.WriteReadmeReleaseOrder(*root)
	if err != nil {
		fmt.Fprintln(problems, err)
		return 1
	}
	if changed {
		fmt.Fprintln(out, packagegate.ReleaseOrderReadme+": the release order was rewritten from "+packagegate.ReleaseOrderFile)
	} else {
		fmt.Fprintln(out, packagegate.ReleaseOrderReadme+": the release order is already what "+packagegate.ReleaseOrderFile+" records")
	}
	return 0
}
