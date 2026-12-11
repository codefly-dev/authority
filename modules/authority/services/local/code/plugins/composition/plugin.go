// Package composition serves codefly.dev/composition: ApplyManifest.
package composition

import (
	"context"
	"crypto"
	"fmt"
	"gateway/pkg/framework"
	"gateway/pkg/wiring"
	"log"

	"github.com/codefly-dev/authority/libraries/authority-core/go/delivered"
	"github.com/codefly-dev/authority/libraries/authority-core/go/domain"
	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/grpc-ecosystem/grpc-gateway/v2/runtime"
	"google.golang.org/grpc"

	"gateway/pkg/business/issuer"
	"gateway/pkg/business/state"
	compositionv1 "gateway/pkg/gen/host/composition/v1"
	authorityplugin "gateway/plugins/authority"
)

// Plugin registers the composition service.
type Plugin struct {
	compositionv1.UnimplementedCompositionServiceServer
	State *state.State
	// Coordinate is supplied by the host configuration, not by a delivery.
	Coordinate string
	// Verifier holds the release keys this implementation pins; nil verifies nothing.
	Verifier *solutionhost.Verifier
	// Carrier admits a delivery credential as the named module's delivery workload.
	Carrier func(ctx context.Context, credential, module string) error
	// Keys are the same pinned release keys, by key id, for the authority's own
	// document delivered with the manifest.
	Keys map[string]crypto.PublicKey
}

// Name is the plugin's identifier.
func (p *Plugin) Name() string { return "composition" }

// RegisterGRPC registers the service.
func (p *Plugin) RegisterGRPC(s *grpc.Server) { compositionv1.RegisterCompositionServiceServer(s, p) }

// RegisterREST registers nothing.
func (p *Plugin) RegisterREST(context.Context, *runtime.ServeMux, string, []grpc.DialOption) error {
	return nil
}

// Migrations: none.
func (p *Plugin) Migrations() []string { return nil }

// ApplyManifest admits only signed deliveries carried by the authenticated
// delivery workload. Core supports immutable replay and terminal withdrawal.
func (p *Plugin) ApplyManifest(ctx context.Context, req *compositionv1.ApplyManifestRequest) (*compositionv1.ApplyManifestResponse, error) {
	if req.GetCarrier() == nil {
		return nil, status.Error(codes.PermissionDenied, "a manifest requires a signed carrier and an authenticated delivery workload")
	}
	carrier, err := p.verified(ctx, req.GetCarrier(), req.GetCredential())
	if err != nil {
		return nil, err
	}
	if _, err := carrier.Manifest(); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "manifest: %v", err)
	}
	var sidecar *state.SignedDocument
	if signed := req.GetAuthority(); signed != nil {
		sidecar = &state.SignedDocument{Document: signed.GetDocument(), Envelope: signed.GetEnvelope()}
		if sidecar.Document == nil {
			sidecar.Document = []byte{}
		}
	}
	m, err := p.read(carrier, sidecar)
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	ids, err := p.State.ApplyDelivered(ctx, p.Coordinate, carrier, req.GetCarrier().GetEnvelope(), sidecar, m)
	if err != nil {
		return nil, authorityplugin.Status(err)
	}
	for _, line := range p.State.PermissionReport() {
		log.Printf("permissions: %s", line)
	}
	return &compositionv1.ApplyManifestResponse{Principal: m.Principal, Generation: m.Generation, InstallationIds: ids}, nil
}

// read is the module a verified carrier composes with the authority's
// document delivered beside it, if any (document), named by the source it was
// read from (delivered.Source).
func (p *Plugin) read(carrier state.Admitted, sidecar *state.SignedDocument) (state.Manifest, error) {
	manifest, err := carrier.Manifest()
	if err != nil {
		return state.Manifest{}, domain.Malformed("manifest: %v", err)
	}
	var doc *delivered.Document
	var document []byte
	if sidecar != nil {
		if doc, err = p.document(sidecar, carrier.Payload(), manifest, carrier.Signer().KeyID); err != nil {
			return state.Manifest{}, err
		}
		document = sidecar.Document
	}
	m, err := delivered.Module(manifest, doc)
	m.Source = delivered.Source(carrier.Payload(), document)
	return m, err
}

// Reread reads every delivery the host keeps again, as this host reads one
// now, its authority document verified again with the pinned keys: the
// generation the core holds of each, re-read in the core
// (authority.Service.RereadModule). A host that keeps its deliveries across
// a start runs this when it starts (RereadKept, which refuses the module of
// a delivery that no longer reads and goes on): what it holds was composed
// by the binary that ran before, and a reader that reads a declaration more
// narrowly now must narrow it now, not at the module's next release. It
// stops at the first delivery it cannot read again, and refuses nothing.
func (p *Plugin) Reread(ctx context.Context) error {
	var first error
	err := p.reread(ctx, func(_ string, err error) {
		if first == nil {
			first = err
		}
	})
	if err != nil {
		return err
	}
	return first
}

// RereadKept is Reread at a start over deliveries an earlier process
// admitted: each is read again as this binary reads one, and re-read in the
// core, where a narrowing applies at once and nothing widens without an
// approval.
//
// A module whose delivery it could not read again stays as every module of
// an earlier start begins: unread, which is refused (state, unread.go). It
// refuses nothing itself, and goes on: a start does not stop serving every
// module because one delivery no longer reads, and it does not serve that
// one on the earlier binary's reading either. It answers one line per
// module it could not read, for the operator.
func (p *Plugin) RereadKept(ctx context.Context) (problems []string, err error) {
	err = p.reread(ctx, func(module string, err error) {
		problems = append(problems, fmt.Sprintf("%s: %v", module, err))
	})
	return problems, err
}

// reread reads again the delivery of every module a kept record names that
// the core holds, and tells unread each one it could not.
//
// It accounts for every record the store kept (state.KeptDeliveries), not
// for the deliveries the host counts as held: the record of a process that
// died between the core applying an admission and the host marking it
// applied says unapplied, and its module is composed and served. For each
// such module the admission read again is the one at the generation the
// core holds, the record's last or the one it replaces.
func (p *Plugin) reread(ctx context.Context, unread func(module string, err error)) error {
	kept, err := p.State.KeptDeliveries()
	if err != nil {
		return err
	}
	for _, k := range kept {
		for _, module := range k.Modules {
			composed, ok := p.State.Module(module)
			if !ok {
				// Nothing of it is served: an admission the core never
				// took, which its replay applies.
				continue
			}
			err := fmt.Errorf("the core holds generation %d, and no delivery kept for binding %s composes it", composed.Generation, k.Binding)
			if held, found := k.At(module, composed.Generation); found {
				var m state.Manifest
				// The kept delivery is verified again, under a key this
				// start pins, before it is read: its own signature, and
				// then its authority document's (read). A delivery with no
				// authority document was read again under no signature at
				// all, so one signed by a key since unpinned was served at
				// every start.
				if err = p.verifiedAgain(ctx, held); err == nil {
					if m, err = p.read(held.Carrier, held.Authority); err == nil {
						_, err = p.State.Reread(ctx, m)
					}
				}
			}
			if err != nil {
				unread(module, err)
			}
		}
	}
	return nil
}

// verifiedAgain verifies a kept delivery's own signature against the release
// keys this start pins. Release keys are pinned for an ownership domain and
// not for a module: any pinned key of the delivery's domain vouches for it,
// which is what lets a delivery be signed again under a new key when one is
// rotated.
func (p *Plugin) verifiedAgain(ctx context.Context, held state.HeldDelivery) error {
	if p.Verifier == nil {
		return fmt.Errorf("this start pins no release key to verify the kept delivery under")
	}
	if _, err := solutionhost.VerifyDelivered(ctx, &solutionhost.Signed{Document: held.Carrier.Payload(), Envelope: held.Envelope}, p.Verifier); err != nil {
		return fmt.Errorf("the kept delivery does not verify under a release key this start pins: %w", err)
	}
	return nil
}

// verified reads the manifest from the carrier's verified document and admits
// the delivery only from the module's own delivery workload.
func (p *Plugin) verified(ctx context.Context, carrier *compositionv1.SignedManifestV1, credential string) (*solutionhost.Delivered, error) {
	if credential == "" {
		return nil, status.Error(codes.PermissionDenied, "a signed delivery requires its delivery workload credential")
	}
	if p.Verifier == nil || p.Carrier == nil {
		return nil, status.Error(codes.FailedPrecondition, "this implementation verifies no delivery: no release keys are pinned")
	}
	delivered, err := solutionhost.VerifyDelivered(ctx, &solutionhost.Signed{Document: carrier.GetDocument(), Envelope: carrier.GetEnvelope()}, p.Verifier)
	if err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "the delivery does not verify: %v", err)
	}
	manifest, err := delivered.Manifest()
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "the delivered manifest does not read: %v", err)
	}
	if err := p.Carrier(ctx, credential, manifest.Alias); err != nil {
		return nil, status.Errorf(codes.PermissionDenied, "the delivery is not carried by %s's delivery workload: %v", manifest.Alias, err)
	}
	return delivered, nil
}

// document reads the authority's document delivered with a verified carrier:
// signed by the key that signed the carrier, for the same module and
// generation, naming the carrier's digest (delivered.VerifyDocument and
// delivered.Pair). Anything else is refused, so a delivery cannot pair one
// release's manifest with another's method policy.
func (p *Plugin) document(signed *state.SignedDocument, carrier []byte, core *solutionhost.ModuleManifest, signer string) (*delivered.Document, error) {
	if err := delivered.VerifyDocument(signed.Document, signed.Envelope, p.Keys, signer); err != nil {
		return nil, err
	}
	var wire compositionv1.AuthorityManifestV1
	if err := proto.Unmarshal(signed.Document, &wire); err != nil {
		return nil, domain.Malformed("the authority's document does not read: %v", err)
	}
	doc := DocumentOf(&wire)
	if err := delivered.Pair(*doc, carrier, core); err != nil {
		return nil, err
	}
	return doc, nil
}

// DocumentOf reads this host's binding of the authority's document as the core's.
func DocumentOf(in *compositionv1.AuthorityManifestV1) *delivered.Document {
	doc := &delivered.Document{Module: in.GetModule(), Generation: in.GetGeneration(), CoreManifestDigest: in.GetCoreManifestDigest(),
		ScopeCeilings: issuer.FromWire(in.GetScopeCeilings()), OwnerAware: in.GetOwnerAware(), InstallationRole: in.GetInstallationRole(), Enforcement: in.GetEnforcement()}
	for _, d := range in.GetEdgeDependencies() {
		doc.EdgeDependencies = append(doc.EdgeDependencies, domain.EdgeDependency{Module: d.GetModule(), Presence: d.GetPresence()})
	}
	doc.SharedKinds = append(doc.SharedKinds, in.GetSharedKinds()...)
	for _, m := range in.GetMethods() {
		doc.Methods = append(doc.Methods, delivered.Method{Method: m.GetMethod(), Requires: issuer.FromWire(m.GetRequires()), AnyCheckedCaller: m.GetAnyCheckedCaller(), Carries: issuer.FromWire(m.GetCarries()), FreshnessSeconds: m.GetFreshnessSeconds()})
	}
	for _, r := range in.GetRoles() {
		role := delivered.Role{Name: r.GetName(), Scopes: issuer.FromWire(r.GetScopes()), InstallationOwned: issuer.FromWire(r.GetInstallationOwnedScopes())}
		for _, entry := range r.GetAudiences() {
			if role.Audiences == nil {
				role.Audiences = map[string]delivered.Scopes{}
			}
			role.Audiences[entry.GetAudience()] = append(role.Audiences[entry.GetAudience()], issuer.FromWire(entry.GetScopes())...)
		}
		for _, through := range r.GetThrough() {
			if role.Through == nil {
				role.Through = map[string]delivered.Scopes{}
			}
			role.Through[through.GetBinding()] = append(role.Through[through.GetBinding()], issuer.FromWire(through.GetScopes())...)
		}
		doc.Roles = append(doc.Roles, role)
	}
	return doc
}

// New is the registry's constructor: the plugin over what Configure wired.
func New() framework.Plugin {
	return &Plugin{State: wiring.State(), Coordinate: wiring.Coordinate(), Verifier: wiring.Verifier(), Carrier: wiring.Carrier(), Keys: wiring.Keys()}
}
