package packagegate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/codefly-dev/core/composition"
	"google.golang.org/genproto/googleapis/api/annotations"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"gopkg.in/yaml.v3"

	hopv1 "github.com/codefly-dev/authority/libraries/hop/go/gen/authority/hop/v1"
	"github.com/codefly-dev/authority/libraries/hop/go/policy"
	"github.com/codefly-dev/authority/libraries/hop/go/routing"
)

// policyExtension is the OpenAPI operation extension a route declares its
// policy with, the authority.hop.v1.Policy a proto method marks itself with.
const policyExtension = "x-codefly-authority-policy"

// declaration is what one published method says of its policy: whether it
// declares one, and why what it declares is not one policy.
type declaration struct {
	declares bool
	invalid  string
}

// undeclared lists, sorted, the published methods of the module at dir that a
// host fronting the module receives with no policy: each served procedure of a
// protobuf contract, each google.api.http route of one, and each operation of
// an OpenAPI contract. It reads them the way the CLI's delivery does
// (codefly-dev/cli pkg/methodpolicy, gitops.HostMethodPolicies): a route the
// REST gateway renders from a proto method carries that method's policy, and
// a service that stands in for a host is left out, since a host that
// implements the interfaces it implements never runs it.
//
// conflicting lists, sorted, the published methods that declare two policies
// (requirements beside any_checked_caller), or a policy that does not read as
// one: the declarations the hop refuses every call to at run time. No service
// is left out of it, a host's stand-in included: no reader of a declaration
// can tell which of the two it means.
func undeclared(dir string, manifest *composition.PackageManifest, catalog *composition.APIContractCatalog, identities []string) (missing, conflicting []string, err error) {
	standIns, err := hostStandIns(dir, identities)
	if err != nil {
		return nil, nil, err
	}
	for _, service := range manifest.Services {
		contracts := slices.Clone(service.APIContracts)
		// The proto first: an OpenAPI route it binds inherits its policy.
		sort.SliceStable(contracts, func(i, j int) bool {
			return contracts[i].Kind == composition.APIContractKindProtobuf && contracts[j].Kind != composition.APIContractKindProtobuf
		})
		declared := map[string]bool{}
		for _, contract := range contracts {
			methods, err := contractPolicies(dir, catalog, service.Name, contract)
			if err != nil {
				return nil, nil, err
			}
			for method, d := range methods {
				declared[method] = declared[method] || d.declares
				if d.invalid != "" {
					conflicting = append(conflicting, service.Name+": "+method+" "+d.invalid)
				}
				// A route is a template inside the grammar every matcher
				// reads (routing.CheckRoute), or it matches no request: the
				// delivery refuses it, and so does this build.
				if err := routing.CheckRoute(method); err != nil {
					conflicting = append(conflicting, service.Name+": "+method+" is a route no host reads: "+err.Error())
				}
			}
		}
		if standIns[service.Name] {
			continue
		}
		for method, declares := range declared {
			if !declares {
				missing = append(missing, service.Name+": "+method)
			}
		}
	}
	sort.Strings(missing)
	sort.Strings(conflicting)
	return missing, slices.Compact(conflicting), nil
}

// hostStandIns are the services that stand in for a host: they run as no
// module identity and export an endpoint implementing a Codefly interface, so
// a host implementing it never runs them (the local authority on a saas host).
func hostStandIns(dir string, identities []string) (map[string]bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, "module.codefly.yaml"))
	if err != nil {
		return nil, err
	}
	var module struct {
		Interface struct {
			Endpoints []struct {
				Service    string   `yaml:"service"`
				Implements []string `yaml:"implements"`
			} `yaml:"endpoints"`
		} `yaml:"interface"`
	}
	if err := yaml.Unmarshal(data, &module); err != nil {
		return nil, err
	}
	standIns := map[string]bool{}
	for _, endpoint := range module.Interface.Endpoints {
		if len(endpoint.Implements) > 0 && !slices.Contains(identities, endpoint.Service) {
			standIns[endpoint.Service] = true
		}
	}
	return standIns, nil
}

// contractPolicies maps each method one contract publishes to what it
// declares.
func contractPolicies(dir string, catalog *composition.APIContractCatalog, service string, contract composition.ProvidedAPIContract) (map[string]declaration, error) {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(contract.Path)))
	if err != nil {
		return nil, err
	}
	switch contract.Kind {
	case composition.APIContractKindProtobuf:
		return protoPolicies(data, served(catalog, service, contract.Endpoint))
	case composition.APIContractKindOpenAPI:
		return routePolicies(data)
	}
	return nil, nil
}

// served is the set of procedures the catalog records for an endpoint.
func served(catalog *composition.APIContractCatalog, service, endpoint string) map[string]bool {
	procedures := map[string]bool{}
	for _, e := range catalog.Endpoints {
		if e.Service == service && e.Endpoint == endpoint {
			for _, s := range e.Services {
				for _, p := range s.Procedures {
					procedures[p] = true
				}
			}
		}
	}
	return procedures
}

func protoPolicies(data []byte, procedures map[string]bool) (map[string]declaration, error) {
	var set descriptorpb.FileDescriptorSet
	if err := (proto.UnmarshalOptions{Resolver: protoregistry.GlobalTypes}).Unmarshal(data, &set); err != nil {
		return nil, err
	}
	// A service the catalog records a procedure of is served: every method
	// the contract gives it is published, recorded or not (a streaming
	// method the catalog leaves out is still one a host receives). A service
	// it records nothing of is another module's, imported, and is not read.
	servedServices := map[string]bool{}
	for procedure := range procedures {
		servedServices[procedure[:strings.LastIndex(procedure, "/")+1]] = true
	}
	methods := map[string]declaration{}
	for _, file := range set.GetFile() {
		for _, service := range file.GetService() {
			prefix := "/" + strings.TrimPrefix(file.GetPackage()+"."+service.GetName(), ".") + "/"
			for _, method := range service.GetMethod() {
				procedure := prefix + method.GetName()
				if !procedures[procedure] && !servedServices[prefix] {
					continue
				}
				declared, _ := proto.GetExtension(method.GetOptions(), hopv1.E_Policy).(*hopv1.Policy)
				// The evaluator's own answers to "does it declare" and "does
				// it say two things", so this gate and the hop cannot differ
				// on a requirement naming no action, or on what is refused.
				methods[procedure] = declarationOf(declared)
				for _, route := range httpRoutes(method.GetOptions()) {
					methods[route] = methods[procedure]
				}
			}
		}
	}
	return methods, nil
}

// declarationOf reads one policy with the hop's own evaluator.
func declarationOf(declared *hopv1.Policy) declaration {
	method := policy.FromProto(declared)
	d := declaration{declares: method.Declares()}
	if err := method.Validate(); err != nil {
		d.invalid = err.Error()
	}
	return d
}

func routePolicies(data []byte) (map[string]declaration, error) {
	var document struct {
		BasePath string                                           `json:"basePath"`
		Paths    map[string]map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	methods := map[string]declaration{}
	for path, operations := range document.Paths {
		for verb, operation := range operations {
			switch verb {
			case "get", "put", "post", "delete", "patch", "head", "options", "trace":
				route := strings.ToUpper(verb) + " " + strings.TrimSuffix(document.BasePath, "/") + path
				written, declares := operation[policyExtension]
				if !declares {
					methods[route] = declaration{}
					continue
				}
				// The extension is the policy in its proto field names; a
				// field it does not define is refused rather than read as
				// nothing required, as core's reader of it does.
				var declared hopv1.Policy
				if err := protojson.Unmarshal(written, &declared); err != nil {
					methods[route] = declaration{declares: true, invalid: "declares a " + policyExtension + " that is not an authority.hop.v1.Policy"}
					continue
				}
				// Written and empty is a marked route that declares nothing:
				// it is refused as one that says nothing would be.
				methods[route] = declarationOf(&declared)
			}
		}
	}
	return methods, nil
}

// httpRoutes are the "<VERB> <template>" routes a method's google.api.http
// option binds it to.
func httpRoutes(options *descriptorpb.MethodOptions) []string {
	rule, ok := proto.GetExtension(options, annotations.E_Http).(*annotations.HttpRule)
	if !ok || rule == nil {
		return nil
	}
	var routes []string
	for _, r := range append([]*annotations.HttpRule{rule}, rule.GetAdditionalBindings()...) {
		var verb, template string
		switch pattern := r.GetPattern().(type) {
		case *annotations.HttpRule_Get:
			verb, template = "GET", pattern.Get
		case *annotations.HttpRule_Put:
			verb, template = "PUT", pattern.Put
		case *annotations.HttpRule_Post:
			verb, template = "POST", pattern.Post
		case *annotations.HttpRule_Delete:
			verb, template = "DELETE", pattern.Delete
		case *annotations.HttpRule_Patch:
			verb, template = "PATCH", pattern.Patch
		case *annotations.HttpRule_Custom:
			verb, template = strings.ToUpper(pattern.Custom.GetKind()), pattern.Custom.GetPath()
		}
		if verb != "" {
			routes = append(routes, verb+" "+template)
		}
	}
	return routes
}

func undeclaredError(missing []string) error {
	return fmt.Errorf("a host fronting the module receives these published methods with no policy (mark each with authority.hop.v1.policy):\n  %s", strings.Join(missing, "\n  "))
}

func conflictingError(conflicting []string) error {
	return fmt.Errorf("these published methods declare two policies, or one that does not read, or are bound to a route outside the route grammar; the hop refuses every call to them (a method declares requires, or any_checked_caller, never both; a route's variable is a whole segment):\n  %s", strings.Join(conflicting, "\n  "))
}

// Policies reports the published methods of the module at dir that declare
// no policy or two: the build-time form of the hop's run-time refusal. It is
// the part of Check a build runs by itself (cmd/policygate); nil when every
// method declares exactly one.
//
// It reads policies from what the package publishes, so it first holds the
// package to publishing them: a module a run admits that ships no package
// manifest is refused, as Check refuses it, instead of passing with nothing
// read; the catalog must be the manifest's; and a procedure a protobuf
// contract serves that the catalog does not record is refused, since its
// policy would otherwise go unread. It does not compare the contracts with
// the services' sources: that is Check's (TestModules), so a build runs both.
func Policies(dir string) error {
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	identities, err := identityServices(dir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, composition.PackageManifestFileName)); errors.Is(err, fs.ErrNotExist) {
		if len(identities) == 0 {
			return nil
		}
		return fmt.Errorf("services %v declare module-identity, so a run admits the module, and it ships no %s: no method policy is published to read", identities, composition.PackageManifestFileName)
	}
	manifest, err := composition.LoadPackageManifest(dir)
	if err != nil {
		return err
	}
	catalog, err := composition.LoadAPIContractCatalog(dir)
	if err != nil {
		return err
	}
	if catalog.Package != manifest.ID || catalog.Version != manifest.Version {
		return fmt.Errorf("the contract catalog names %s@%s and the package manifest %s@%s; run `codefly generate contracts`", catalog.Package, catalog.Version, manifest.ID, manifest.Version)
	}
	if err := composition.ValidatePackageAPIContracts(dir, manifest, catalog); err != nil {
		return err
	}
	return policies(dir, manifest, catalog, identities)
}

func policies(dir string, manifest *composition.PackageManifest, catalog *composition.APIContractCatalog, identities []string) error {
	missing, conflicting, err := undeclared(dir, manifest, catalog, identities)
	if err != nil {
		return err
	}
	var problems []error
	if len(missing) > 0 {
		problems = append(problems, undeclaredError(missing))
	}
	if len(conflicting) > 0 {
		problems = append(problems, conflictingError(conflicting))
	}
	return errors.Join(problems...)
}
