package hop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	authorityv1 "github.com/codefly-dev/authority/libraries/authority-client/go/gen/host/authority/v1"
	"github.com/codefly-dev/authority/libraries/authority-client/go/refusal"
	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
	core "github.com/codefly-dev/core/workcontext"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
)

// Generated-input tests of what a module's verifier reads off a call: the
// whole stamped call (every x-codefly-* header a hop writes), the admitted
// grants header, and the audience a hop reads off its own credential.
// `go test` runs the seeds; a long run is
//
//	go test . -run '^$' -fuzz '^FuzzVerifyStampedCall$' -fuzztime 10m

// stampedCall is one row of the shared stamp vectors that Go admits.
type stampedCall struct {
	Name     string
	Audience string
	Method   string
	Now      int64
	Keys     json.RawMessage
	Headers  [][2]string
	Accept   bool
	Declared map[string]stampDeclared
}

// admittedCalls are the shared vectors every verifier admits, read from the
// file Python and TypeScript replay.
func admittedCalls(t testing.TB) []stampedCall {
	t.Helper()
	data, err := os.ReadFile(stampsPath)
	if err != nil {
		t.Fatal(err)
	}
	var rows, admitted []stampedCall
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Accept && row.Keys != nil {
			admitted = append(admitted, row)
		}
	}
	if len(admitted) < 10 {
		t.Fatalf("only %d admitted stamp vectors", len(admitted))
	}
	return admitted
}

// quiet drops the verifier's log lines for the test: it writes two for every
// refused stamp, and these tests refuse thousands.
func quiet(t testing.TB) {
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(previous) })
}

// verify delivers headers to a fresh verifier of the vector's module, at the
// vector's clock, on a replay store of its own.
func (c stampedCall) verify(t testing.TB, headers [][2]string) error {
	t.Helper()
	response := &authorityv1.KeysResponse{}
	if err := protojson.Unmarshal(c.Keys, response); err != nil {
		t.Fatal(err)
	}
	var opts []VerifierOption
	if c.Declared != nil {
		opts = append(opts, Declarations(declaredAs(c.Declared)))
	}
	verifier, err := NewVerifier(context.Background(), &keys{literalResponse: true, response: response}, c.Audience, core.NewMemoryReplayStore(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	verifier.now = func() time.Time { return time.Unix(c.Now, 0) }
	md := metadata.MD{}
	for _, pair := range headers {
		md.Append(pair[0], pair[1])
	}
	_, err = verifier.Verify(context.Background(), md, c.Method)
	if err != nil {
		var reason refusal.Reason
		if !errors.Is(err, workcontext.ErrUnauthenticated) || !errors.As(err, &reason) {
			t.Fatalf("a refusal without a reason: %v", err)
		}
	}
	return err
}

// edited is the call with one header's value replaced.
func (c stampedCall) edited(header int, value string) [][2]string {
	headers := slices.Clone(c.Headers)
	headers[header][1] = value
	return headers
}

// Every header a hop writes is bound: the call a hop stamped is admitted, and
// the same call with any one header's value edited is refused. Nothing a
// fuzzer writes carries the authority's or the hop's signature, so no edit
// can be another genuine call.
func FuzzVerifyStampedCall(f *testing.F) {
	quiet(f)
	calls := admittedCalls(f)
	f.Add(uint8(0), uint8(0), uint16(0), uint8(0), []byte{})
	f.Add(uint8(0), uint8(1), uint16(3), uint8(1), []byte("A"))
	f.Add(uint8(3), uint8(6), uint16(200), uint8(0), []byte("\n"))
	f.Add(uint8(9), uint8(10), uint16(9999), uint8(2), []byte("="))
	f.Fuzz(func(t *testing.T, which, header uint8, position uint16, remove uint8, insert []byte) {
		call := calls[int(which)%len(calls)]
		at := int(header) % len(call.Headers)
		value := call.Headers[at][1]
		start := int(position) % (len(value) + 1)
		end := min(start+int(remove)%4, len(value))
		changed := value[:start] + string(insert) + value[end:]
		err := call.verify(t, call.edited(at, changed))
		if changed == value {
			if err != nil {
				t.Fatalf("%s: the call as the hop stamped it is refused: %v", call.Name, err)
			}
			return
		}
		if err == nil {
			t.Fatalf("%s: admitted with %s edited from %q to %q", call.Name, call.Headers[at][0], value, changed)
		}
	})
}

// The same law, exhaustively for one byte, on the first admitted vector: each
// byte of each header's value with its low bit flipped, removed, and with a
// byte inserted before it; and each header removed, emptied and repeated.
func TestEverySingleByteEditOfAStampedCallIsRefused(t *testing.T) {
	quiet(t)
	call := admittedCalls(t)[0]
	if err := call.verify(t, call.Headers); err != nil {
		t.Fatalf("%s: the call as the hop stamped it is refused: %v", call.Name, err)
	}
	edits := 0
	for at, header := range call.Headers {
		name, value := header[0], header[1]
		try := func(what string, headers [][2]string) {
			edits++
			if err := call.verify(t, headers); err == nil {
				t.Errorf("%s: admitted with %s %s (was %q)", call.Name, name, what, value)
			}
		}
		for position := range len(value) {
			flipped := []byte(value)
			flipped[position] ^= 1
			try("flipped at "+string(rune('0'+position%10)), call.edited(at, string(flipped)))
			try("shortened", call.edited(at, value[:position]+value[position+1:]))
			try("lengthened", call.edited(at, value[:position]+"A"+value[position:]))
		}
		try("lengthened at its end", call.edited(at, value+"A"))
		try("repeated", append(slices.Clone(call.Headers), header))
		// A header whose value is already empty says the same thing absent.
		if value == "" {
			continue
		}
		try("emptied", call.edited(at, ""))
		removed := slices.Delete(slices.Clone(call.Headers), at, at+1)
		if name == AdmittedKey {
			// The one header whose absence is admitted, by design: a hop
			// older than the key stamps none, and the module is then handed
			// no admission (Admitted answers false) rather than a refusal.
			// Held here so the exception stays exactly this one header.
			if err := call.verify(t, removed); err != nil {
				t.Errorf("%s: refused with %s removed, which a hop older than the key never stamps: %v", call.Name, name, err)
			}
			continue
		}
		try("removed", removed)
	}
	if edits < 1000 {
		t.Fatalf("only %d edits were tried", edits)
	}
}

// The admitted-grants header authenticates nothing (the verifier compares it
// with what it derives from the token), but it is decoded from the caller's
// bytes: decoding never panics, and what decodes is encoded to one canonical
// value that decodes to itself.
func FuzzGrantsOf(f *testing.F) {
	for _, call := range admittedCalls(f) {
		for _, header := range call.Headers {
			if header[0] == AdmittedKey {
				f.Add(header[1])
			}
		}
	}
	for _, raw := range []string{`[]`, `[["k","a","o",["b","a","a"]],["k","a","o",[]]]`, `[[null,null,null,null]]`, `[["k","a","o"]]`, `[1]`, `null`, `[["k","a","o",null]]`, `{}`} {
		f.Add(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	}
	f.Add("not base64!")
	// One value spelled other ways: each is refused (the header has one spelling).
	for _, respelled := range admittedRespellings {
		f.Add(respelled)
	}
	f.Fuzz(func(t *testing.T, value string) {
		grants, err := GrantsOf(value)
		if err != nil {
			if grants != nil {
				t.Fatal("a refusal hands back grants")
			}
			return
		}
		// What decodes is canonical unpadded base64url: the alphabet alone,
		// and zero in the unused bits.
		if raw, err := base64.RawURLEncoding.DecodeString(value); err != nil || base64.RawURLEncoding.EncodeToString(raw) != value || strings.ContainsAny(value, "\r\n =") {
			t.Fatalf("a header that is not canonical base64url decodes: %q", value)
		}
		encoded, err := EncodeGrants(grants)
		if err != nil {
			t.Fatalf("decoded grants cannot be encoded: %v", err)
		}
		again, err := GrantsOf(encoded)
		if err != nil {
			t.Fatalf("an encoded value does not decode: %v", err)
		}
		if !slices.EqualFunc(again, canonical(grants), func(a, b Grant) bool { return compareGrants(a, b) == 0 }) {
			t.Fatalf("grants do not round trip: %v then %v", canonical(grants), again)
		}
		if twice, err := EncodeGrants(again); err != nil || twice != encoded {
			t.Fatalf("the encoding is not a fixed point: %q then %q", encoded, twice)
		}
	})
}

// admittedRespellings are the header value "W10" (the JSON array []) spelled
// other ways: a line break inside it, padding, the standard alphabet's
// padding, and another value of the unused bits of its last character.
var admittedRespellings = []string{"W1\n0", "W1\r\n0", "W10\n", " W10", "W10=", "W11", "W12", "W13"}

// The admitted-grants header has one spelling. Before the canonical rule the
// Go reader took a line break and any value of the unused bits, and the
// Python and TypeScript readers removed line breaks before decoding.
func TestTheAdmittedHeaderHasOneSpelling(t *testing.T) {
	if grants, err := GrantsOf("W10"); err != nil || len(grants) != 0 {
		t.Fatalf("the canonical spelling: %v %v", grants, err)
	}
	for _, value := range admittedRespellings {
		if _, err := GrantsOf(value); err == nil {
			t.Errorf("%q decodes", value)
		}
	}
}

func FuzzCredentialAudience(f *testing.F) {
	segment := func(raw string) string { return base64.RawURLEncoding.EncodeToString([]byte(raw)) }
	for _, claims := range []string{`{"aud":"authority"}`, `{"aud":["authority"]}`, `{"aud":["a","b"]}`, `{"aud":""}`, `{"aud":null}`, `{}`, `[]`, `{"aud":{"a":1}}`} {
		f.Add("e30." + segment(claims) + ".AA")
	}
	f.Add("a.b")
	f.Add("..")
	f.Fuzz(func(t *testing.T, credential string) {
		audience, err := CredentialAudience(credential)
		if (err == nil) != (audience != "") {
			t.Fatalf("CredentialAudience(%q) = %q, %v", credential, audience, err)
		}
	})
}
