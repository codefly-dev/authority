package packagegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The role scenario calls the Directory API directly. It can pass even
// when the edge has no page to serve at its root.
func TestPlaygroundEdgeServesTheComposedDirectoryPage(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "playground", name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var workspace struct {
		Modules []struct{ Name, Source, Module, Version, Path string }
	}
	if err := yaml.Unmarshal(read("workspace.codefly.yaml"), &workspace); err != nil {
		t.Fatal(err)
	}
	var page string
	for _, m := range workspace.Modules {
		if m.Source == "obin-ai/module-directory" && m.Module == "playground-ui/modules/directory-playground" && m.Version != "" && m.Path == "" {
			page = m.Name
		}
	}
	if page == "" {
		t.Fatal("compose the Directory web module from a pinned source")
	}
	want := "FRONTEND=${endpoint:" + page + "/web/http}"
	for line := range strings.Lines(string(read("configurations/local/edge.env"))) {
		if strings.TrimSpace(line) == want {
			return
		}
	}
	t.Fatalf("edge must serve the composed web endpoint, expected %s", want)
}
