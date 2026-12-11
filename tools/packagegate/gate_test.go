package packagegate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"

	hopv1 "github.com/codefly-dev/authority/libraries/hop/go/gen/authority/hop/v1"
)

// Every module of the repository is deliverable as the package it declares.
func TestModules(t *testing.T) {
	modules, err := filepath.Glob(filepath.Join("..", "..", "modules", "*", "module.codefly.yaml"))
	if err != nil || len(modules) == 0 {
		t.Fatalf("no module found under modules/: %v", err)
	}
	for _, module := range modules {
		dir := filepath.Dir(module)
		t.Run(filepath.Base(dir), func(t *testing.T) {
			if err := Check(dir); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The gate refuses what stopped a run: a module-identity module with no
// package manifest, and a contract its service's sources have moved past.
func TestRefusals(t *testing.T) {
	cases := map[string]struct {
		mutate func(t *testing.T, dir string)
		want   string
	}{
		"no package manifest": {
			mutate: func(t *testing.T, dir string) { remove(t, filepath.Join(dir, "module.package.codefly.yaml")) },
			want:   "declare module-identity",
		},
		"a proto moved": {
			mutate: func(t *testing.T, dir string) {
				appendTo(t, filepath.Join(dir, "services", "hop", "proto", "api.proto"), "\n// moved\n")
			},
			want: "contract hop/grpc is stale",
		},
		"a proto added": {
			mutate: func(t *testing.T, dir string) {
				appendTo(t, filepath.Join(dir, "services", "local", "proto", "host", "added.proto"), "syntax = \"proto3\";\n")
			},
			want: "added.proto is missing",
		},
		"an OpenAPI document moved": {
			mutate: func(t *testing.T, dir string) {
				appendTo(t, filepath.Join(dir, "services", "local", "openapi", "api.swagger.json"), " ")
			},
			want: "contract local/rest is stale",
		},
		"a contract file edited": {
			mutate: func(t *testing.T, dir string) {
				appendTo(t, filepath.Join(dir, "contracts", "api", "hop", "grpc", "contract.binpb"), "x")
			},
			want: "does not match catalog digest",
		},
		"the hop's Version unmarked": {
			mutate: func(t *testing.T, dir string) {
				contract := filepath.Join(dir, "contracts", "api", "hop", "grpc", "contract.binpb")
				data, err := os.ReadFile(contract)
				if err != nil {
					t.Fatal(err)
				}
				var set descriptorpb.FileDescriptorSet
				if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(data, &set); err != nil {
					t.Fatal(err)
				}
				for _, file := range set.GetFile() {
					for _, service := range file.GetService() {
						for _, method := range service.GetMethod() {
							if method.GetOptions() != nil {
								proto.ClearExtension(method.GetOptions(), hopv1.E_Policy)
							}
						}
					}
				}
				unmarked, err := proto.MarshalOptions{Deterministic: true}.Marshal(&set)
				if err != nil {
					t.Fatal(err)
				}
				redigest(t, dir, contract, unmarked)
			},
			want: "hop: /authority.hop.v1.HopService/Version",
		},
		"a method declaring two policies": {
			mutate: func(t *testing.T, dir string) {
				declareBoth(t, dir, filepath.Join("contracts", "api", "hop", "grpc", "contract.binpb"), "Version")
			},
			want: "hop: /authority.hop.v1.HopService/Version declares both requirements and any_checked_caller",
		},
		// A host's stand-in is not held to declaring, and is still refused a
		// declaration nobody can read one way.
		"a host-interface method declaring two policies": {
			mutate: func(t *testing.T, dir string) {
				declareBoth(t, dir, filepath.Join("contracts", "api", "local", "grpc", "contract.binpb"), "Keys")
			},
			want: "local: /host.authority.v1.AuthorityService/Keys declares both requirements and any_checked_caller",
		},
		"a route declaring two policies": {
			mutate: func(t *testing.T, dir string) {
				addRoute(t, dir, `{"get": {"operationId": "extra", "x-codefly-authority-policy": {"requires": [{"resource_kind": "console.identity", "actions": ["read"]}], "any_checked_caller": true}}}`)
			},
			want: "hop: GET /extra declares both requirements and any_checked_caller",
		},
		"a route whose policy is not a policy": {
			mutate: func(t *testing.T, dir string) {
				addRoute(t, dir, `{"get": {"operationId": "extra", "x-codefly-authority-policy": {"anyone": true}}}`)
			},
			want: "hop: GET /extra declares a x-codefly-authority-policy that is not an authority.hop.v1.Policy",
		},
		"a route marked with a policy that declares nothing": {
			mutate: func(t *testing.T, dir string) {
				addRoute(t, dir, `{"get": {"operationId": "extra", "x-codefly-authority-policy": {}}}`)
			},
			want: "hop: GET /extra",
		},
		// A declared route whose template is outside the route grammar: it
		// matches no request, so its policy is one no call is held to.
		"a route with two variables in one segment": {
			mutate: func(t *testing.T, dir string) {
				addRouteAt(t, dir, "/extra/{a}-{b}", `{"get": {"operationId": "extra", "x-codefly-authority-policy": {"any_checked_caller": true}}}`)
			},
			want: "hop: GET /extra/{a}-{b} is a route no host reads",
		},
		"a route with a literal before a spanning variable": {
			mutate: func(t *testing.T, dir string) {
				addRouteAt(t, dir, "/extra/f-{rest=**}", `{"get": {"operationId": "extra", "x-codefly-authority-policy": {"any_checked_caller": true}}}`)
			},
			want: "hop: GET /extra/f-{rest=**} is a route no host reads",
		},
		"a route no proto method binds, unmarked": {
			mutate: func(t *testing.T, dir string) { addRoute(t, dir, `{"get": {"operationId": "extra"}}`) },
			want:   "hop: GET /extra",
		},
		"a host-interface service that runs as the module": {
			mutate: func(t *testing.T, dir string) {
				appendTo(t, filepath.Join(dir, "services", "local", "service.codefly.yaml"), "module-identity: true\n")
			},
			want: "local: /host.authority.v1.AuthorityService/Issue",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "modules", "authority"))); err != nil {
				t.Fatal(err)
			}
			c.mutate(t, dir)
			err := Check(dir)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Check() = %v, want an error containing %q", err, c.want)
			}
		})
	}
}

// A route that declares one policy passes: the gate refuses none and two, not
// a route for being a route.
func TestARouteDeclaringOnePolicyPasses(t *testing.T) {
	for name, written := range map[string]string{
		"requires":           `{"requires": [{"resource_kind": "console.identity", "actions": ["read"]}]}`,
		"any checked caller": `{"any_checked_caller": true}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "modules", "authority"))); err != nil {
				t.Fatal(err)
			}
			addRoute(t, dir, `{"get": {"operationId": "extra", "x-codefly-authority-policy": `+written+`}}`)
			if err := Check(dir); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Policies is the policy part of Check alone: it names every method that
// declares none and every method that declares two, together.
func TestPoliciesNamesEveryMethodDeclaringNoneOrTwo(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "modules", "authority"))); err != nil {
		t.Fatal(err)
	}
	if err := Policies(dir); err != nil {
		t.Fatalf("the module as it is: %v", err)
	}
	declareBoth(t, dir, filepath.Join("contracts", "api", "hop", "grpc", "contract.binpb"), "Version")
	addRoute(t, dir, `{"get": {"operationId": "extra"}}`)
	err := Policies(dir)
	for _, want := range []string{"with no policy", "hop: GET /extra", "declare two policies", "hop: /authority.hop.v1.HopService/Version declares both"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Policies() = %v, want an error containing %q", err, want)
		}
	}
	if err := Policies(t.TempDir() + "/absent"); err == nil {
		t.Fatal("a directory that is no module passed")
	}
}

// The command's check alone closes the shapes it could be handed: an OpenAPI
// trace operation, a method of a served service the catalog does not record,
// and a module a run admits that publishes no package to read policies from.
func TestPoliciesReadsWhatTheCatalogLeavesOut(t *testing.T) {
	module := func(t *testing.T) string {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "modules", "authority"))); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	for name, tc := range map[string]struct {
		mutate func(t *testing.T, dir string)
		want   string
	}{
		"a trace operation, unmarked": {
			mutate: func(t *testing.T, dir string) { addRoute(t, dir, `{"trace": {"operationId": "extra"}}`) },
			want:   "hop: TRACE /extra",
		},
		"a streaming method the catalog does not record": {
			mutate: func(t *testing.T, dir string) {
				contract := filepath.Join(dir, "contracts", "api", "hop", "grpc", "contract.binpb")
				data, err := os.ReadFile(contract)
				if err != nil {
					t.Fatal(err)
				}
				var set descriptorpb.FileDescriptorSet
				if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(data, &set); err != nil {
					t.Fatal(err)
				}
				added := false
				for _, file := range set.GetFile() {
					for _, service := range file.GetService() {
						if service.GetName() != "HopService" {
							continue
						}
						first := service.GetMethod()[0]
						service.Method = append(service.Method, &descriptorpb.MethodDescriptorProto{
							Name: proto.String("Watch"), InputType: first.InputType, OutputType: first.OutputType, ServerStreaming: proto.Bool(true)})
						added = true
					}
				}
				if !added {
					t.Fatal("the hop's contract serves no HopService")
				}
				streaming, err := proto.MarshalOptions{Deterministic: true}.Marshal(&set)
				if err != nil {
					t.Fatal(err)
				}
				redigest(t, dir, contract, streaming)
			},
			want: "hop: /authority.hop.v1.HopService/Watch",
		},
		"no package manifest": {
			mutate: func(t *testing.T, dir string) { remove(t, filepath.Join(dir, "module.package.codefly.yaml")) },
			want:   "no method policy is published to read",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := module(t)
			tc.mutate(t, dir)
			if err := Policies(dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Policies() = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// declareBoth marks one method of a protobuf contract with requirements and
// any_checked_caller at once, and moves the contract's digest.
func declareBoth(t *testing.T, dir, contract, method string) {
	t.Helper()
	contract = filepath.Join(dir, contract)
	data, err := os.ReadFile(contract)
	if err != nil {
		t.Fatal(err)
	}
	var set descriptorpb.FileDescriptorSet
	if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	marked := false
	for _, file := range set.GetFile() {
		for _, service := range file.GetService() {
			for _, m := range service.GetMethod() {
				if m.GetName() != method {
					continue
				}
				if m.Options == nil {
					m.Options = &descriptorpb.MethodOptions{}
				}
				proto.SetExtension(m.Options, hopv1.E_Policy, &hopv1.Policy{
					AnyCheckedCaller: true,
					Requires:         []*hopv1.Requirement{{ResourceKind: "console.identity", Actions: []string{"read"}}},
				})
				marked = true
			}
		}
	}
	if !marked {
		t.Fatalf("%s serves no method %s", contract, method)
	}
	both, err := proto.MarshalOptions{Deterministic: true}.Marshal(&set)
	if err != nil {
		t.Fatal(err)
	}
	redigest(t, dir, contract, both)
}

// addRoute publishes one more path, /extra, in the hop's OpenAPI contract
// and its source, with the operations given.
func addRoute(t *testing.T, dir, operations string) {
	t.Helper()
	addRouteAt(t, dir, "/extra", operations)
}

func addRouteAt(t *testing.T, dir, path, operations string) {
	t.Helper()
	contract := filepath.Join(dir, "contracts", "api", "hop", "http", "openapi.json")
	data, err := os.ReadFile(contract)
	if err != nil {
		t.Fatal(err)
	}
	extra := strings.Replace(string(data), `"paths": {`, `"paths": {"`+path+`": `+operations+`,`, 1)
	if extra == string(data) {
		t.Fatal("the hop's OpenAPI contract has no paths object")
	}
	redigest(t, dir, contract, []byte(extra))
	if err := os.WriteFile(filepath.Join(dir, "services", "hop", "openapi", "api.swagger.json"), []byte(extra), 0o644); err != nil {
		t.Fatal(err)
	}
}

func remove(t *testing.T, file string) {
	t.Helper()
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, file, text string) {
	t.Helper()
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

// redigest writes a contract file and moves its digest in the package manifest
// and the catalog, as `codefly generate contracts` would.
func redigest(t *testing.T, dir, contract string, data []byte) {
	t.Helper()
	before, err := os.ReadFile(contract)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contract, data, 0o644); err != nil {
		t.Fatal(err)
	}
	digest := func(b []byte) string { sum := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(sum[:]) }
	for _, file := range []string{filepath.Join(dir, "module.package.codefly.yaml"), filepath.Join(dir, "contracts", "api", "catalog.codefly.json")} {
		content, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		moved := strings.ReplaceAll(string(content), digest(before), digest(data))
		if moved == string(content) {
			t.Fatalf("%s names no digest of %s", file, contract)
		}
		if err := os.WriteFile(file, []byte(moved), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
