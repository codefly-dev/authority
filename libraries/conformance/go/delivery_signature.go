package conformance

import (
	"context"
	"testing"

	"github.com/codefly-dev/authority/libraries/solutionhost/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// unsignedDelivery: a delivery grants nothing unless its envelope is the
// release signer's over exactly the document delivered. A manifest with no
// envelope, and one carried under the envelope of another document (changed
// after it was signed), are refused, and the module they name is not
// composed: nobody is issued anything at it.
func (c *client) unsignedDelivery(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "a delivery that is unsigned, or changed after it was signed, is refused and composes nothing", func(t *testing.T, c *client, f Fixture) {
		if f.SignManifest == nil || f.DeliveryCredential == nil {
			t.Fatal("required conformance fixture missing: a release signer and delivery workload credential")
		}
		const alias = "conformance-unsigned"
		carrier := func(kinds ...string) []byte {
			payload, err := solutionhost.SignedPayload(&solutionhost.ModuleManifest{
				Schema: solutionhost.SchemaModuleManifestV1, Binding: alias, Alias: alias, Kind: solutionhost.Kind("module"), Generation: 1,
				Host:      solutionhost.HostTarget{Coordinate: f.HostCoordinate, Domain: f.HostDomain},
				Release:   solutionhost.Release{Publisher: "conformance", Name: alias, Version: "0.1.0"},
				Workloads: []solutionhost.Workload{{Service: alias, Container: "app"}},
				Authority: &solutionhost.Authority{Principal: alias, ResourceKinds: kinds},
			})
			if err != nil {
				t.Fatal(err)
			}
			return payload
		}
		delivered, signed := carrier("conformance.unsigned", "conformance.widened"), carrier("conformance.unsigned")
		other, err := f.SignManifest(signed)
		if err != nil {
			t.Fatal(err)
		}
		for name, envelope := range map[string][]byte{
			"no envelope":                      nil,
			"the envelope of another document": other,
		} {
			_, err := c.call(ctx, "host.composition.v1.CompositionService", "ApplyManifest", map[string]any{
				"carrier": map[string]any{"document": delivered, "envelope": envelope}, "credential": f.DeliveryCredential(alias)})
			if code := status.Code(err); code != codes.PermissionDenied && code != codes.InvalidArgument && code != codes.Unauthenticated {
				t.Fatalf("a delivery with %s must be refused PermissionDenied, InvalidArgument or Unauthenticated, got %v", name, err)
			}
			if status.Convert(err).Message() == "" {
				t.Fatalf("a delivery with %s is refused with no reason", name)
			}
			t.Logf("refusal: %s: %s", status.Code(err), status.Convert(err).Message())
		}
		sess := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.AdminToken})
		_, err = c.call(as(ctx, sess), "host.authority.v1.AuthorityService", "Issue", map[string]any{"person": map[string]any{}, "audience": alias})
		refused(t, err, codes.NotFound, alias)
	})
}
