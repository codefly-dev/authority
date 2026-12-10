package conformance

import (
	"context"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

func (c *client) sessionDisplayNames(t *testing.T, ctx context.Context, f Fixture) {
	c.run(t, f, "Current names the person and organization for display", func(t *testing.T, c *client, f Fixture) {
		descriptor, err := c.files.FindDescriptorByName("host.session.v1.Session")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"person_display_name", "organization_display_name"} {
			if descriptor.(protoreflect.MessageDescriptor).Fields().ByName(protoreflect.Name(name)) == nil {
				t.Fatal("required interface fields absent: host.session.v1.Session needs person_display_name = 7 and organization_display_name = 8")
			}
		}
		sess := c.must(t, ctx, "host.session.v1.SessionService", "SignIn", map[string]any{"fixture_token": f.ViewerToken})
		current := c.must(t, as(ctx, sess), "host.session.v1.SessionService", "Current", map[string]any{})
		for _, name := range []string{"person_display_name", "organization_display_name"} {
			if str(current, name) == "" {
				t.Fatalf("Current returned no %s", name)
			}
		}
		if str(current, "person_id") != str(sess, "person_id") || str(current, "organization_id") != f.Organization {
			t.Fatal("Current changed person or organization")
		}
	})
}
