package conformance

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// held is a testing.TB that records a failure instead of failing: what a
// case of the suite does with one refusal, seen from outside.
type held struct {
	testing.TB
	failed string
}

func (h *held) Helper()                   {}
func (h *held) Logf(string, ...any)       {}
func (h *held) Fatalf(f string, a ...any) { h.failed = f; runtime.Goexit() }

// holds runs check as a case would and answers whether it passed.
func holds(check func(t testing.TB)) bool {
	h := &held{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		check(h)
	}()
	<-done
	return h.failed == ""
}

// A refusal is held to its status code, which is what the contract
// specifies, and to no wording but the contract's. A host that words a
// widening ask its own way passes the case a host built on this
// repository's core passes; the suite matched the core's word for it
// ("widens"), and a host with its own decision text failed for its prose.
// An ask that was served is not a refusal, whatever it returned; and where
// the contract does state a text, the text is required.
func TestARefusalIsHeldToItsCodeAndToNoWordingButTheContracts(t *testing.T) {
	ownWords := status.Error(codes.PermissionDenied, "request exceeds the caller's grant on resource 7")
	if !holds(func(t testing.TB) { refused(t, ownWords, codes.PermissionDenied, "widens") }) {
		t.Fatal("a widening ask refused PermissionDenied in the host's own words fails the case: the suite holds the host to prose the contract does not specify")
	}
	if !holds(func(t testing.TB) {
		refused(t, status.Error(codes.PermissionDenied, ""), codes.PermissionDenied, "holds no role")
	}) {
		t.Fatal("a refusal that says nothing beside its code fails the case")
	}
	if holds(func(t testing.TB) { refused(t, nil, codes.PermissionDenied, "widens") }) {
		t.Fatal("an ask that was served passes for a refusal: trimmed and served is not refused")
	}
	if holds(func(t testing.TB) {
		refused(t, status.Error(codes.NotFound, "widens"), codes.PermissionDenied, "widens")
	}) {
		t.Fatal("a refusal with another code passes because its words match")
	}
	// The texts the contract states are required, where it states them.
	if holds(func(t testing.TB) {
		refusedNaming(t, status.Error(codes.NotFound, "no such grant"), codes.NotFound, reasonNothingRevoked)
	}) {
		t.Fatal("a revoke of nothing that does not say what the contract states passes")
	}
	if !holds(func(t testing.TB) {
		refusedNaming(t, status.Error(codes.NotFound, "access: nothing was revoked"), codes.NotFound, reasonNothingRevoked)
	}) {
		t.Fatal("a revoke of nothing that says what the contract states fails")
	}
	if !holds(func(t testing.TB) {
		refusedNaming(t, status.Error(codes.FailedPrecondition, "INSTALLATION_APPROVAL_REQUIRED: review the offer"), codes.FailedPrecondition, reasonApproval, "REQUIRED")
	}) || holds(func(t testing.TB) {
		refusedNaming(t, status.Error(codes.FailedPrecondition, "INSTALLATION_APPROVAL_DIGEST_CHANGED"), codes.FailedPrecondition, reasonApproval, "REQUIRED")
	}) {
		t.Fatal("an approval's refusal is not held to the reason the contract names")
	}
}

// Every reason text the suite requires of a host is one the contract
// states, in the document named for it, and this package's README lists
// exactly those. And nothing else in the suite matches a host's wording: a
// file that reads a refusal's text is one of the few known to, each for a
// reason that is not a wording required of a host.
func TestEveryReasonAHostIsHeldToIsStatedByTheContract(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	section := string(readme)
	start := strings.Index(section, "## Reason texts a host is held to")
	if start < 0 {
		t.Fatal("the README has no section \"Reason texts a host is held to\"")
	}
	section = section[start:]
	section = section[:strings.Index(section[3:], "\n## ")+3]
	for reason, where := range contractReasons {
		// As the element states it: the words of its own comment (and, for
		// a message, of its body), whatever the line breaks.
		element := protoElement(t, filepath.Join(root, where.document), where.element)
		if !strings.Contains(strings.Join(strings.Fields(strings.ReplaceAll(element, "//", " ")), " "), strings.TrimSpace(string(reason))) {
			t.Errorf("the suite holds a host to the reason %q, and %q of %s does not state it", reason, strings.TrimSpace(where.element), where.document)
		}
		if !strings.Contains(section, "`"+string(reason)+"`") {
			t.Errorf("the suite holds a host to the reason %q, and the README's list of reason texts does not name it", reason)
		}
	}
	// The README lists no text the suite's list does not hold.
	for _, row := range regexp.MustCompile("(?m)^\\| `([^`]+)`").FindAllStringSubmatch(section, -1) {
		if _, held := contractReasons[contractReason(row[1])]; !held {
			t.Errorf("the README lists the reason text %q, and the suite's list (reasons.go) does not hold it", row[1])
		}
	}
	// Who reads a refusal's text, and why it is no wording required of a host.
	reads := map[string]string{
		"reasons.go":            "refusedNaming, for the texts the contract states",
		"suspension.go":         "the suspension's stated reason, and that the reason it was placed for is not disclosed",
		"access_revisions.go":   "non-disclosure: the refusals of an organization that exists and one that does not, compared with each other",
		"access_cases.go":       "non-disclosure: two refusals compared with each other, and a name a refusal must not contain",
		"conformance.go":        "advice: Advise answers the refusal Check gives, compared with each other",
		"freshness.go":          "the suite's own enforcer, which says whose refusal it relays",
		"forwarded_context.go":  "the client library's own verification errors",
		"delivery_signature.go": "logged, not matched",
	}
	text := regexp.MustCompile(`status\.Convert\([^)]*\)\.Message\(\)|err\.Error\(\)`)
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, known := reads[file]; !known && text.Match(source) {
			t.Errorf("%s reads the text of a refusal, and is not one of the files known to: a case holds a host to a status code, and to a reason only through refusedNaming (reasons.go)", file)
		}
	}
}

// protoElement is one element of a proto file: the comment directly above
// the line that declares it and, for a message, its body. It fails the test
// when the file declares no such element.
func protoElement(t *testing.T, path, declared string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(raw), "\n")
	for at, line := range lines {
		if !strings.HasPrefix(strings.TrimSpace(line), declared) {
			continue
		}
		first := at
		for first > 0 && strings.HasPrefix(strings.TrimSpace(lines[first-1]), "//") {
			first--
		}
		last := at
		if strings.HasPrefix(strings.TrimSpace(line), "message ") {
			for last < len(lines)-1 && lines[last] != "}" {
				last++
			}
		}
		return strings.Join(lines[first:last+1], "\n")
	}
	t.Fatalf("%s declares no element starting %q", path, declared)
	return ""
}

// A reason text stated somewhere else in a proto file is not stated by the
// element the suite names for it: the check reads the element, not the file.
func TestAReasonIsHeldToTheElementThatStatesItNotToTheFile(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	suspend := protoElement(t, filepath.Join(root, authorityProto), "rpc Suspend(")
	if !strings.Contains(suspend, string(reasonSuspended)) {
		t.Fatal("the comment of Suspend does not state the suspension's reason")
	}
	// The same file states it; another of its elements does not.
	if keys := protoElement(t, filepath.Join(root, authorityProto), "rpc Keys("); strings.Contains(keys, string(reasonSuspended)) {
		t.Fatal("the element read for Keys holds Suspend's words: the check reads more than the element")
	}
	approval := protoElement(t, filepath.Join(root, installationProto), "message ConsentApproval ")
	if !strings.Contains(approval, string(reasonApproval)) || !strings.Contains(approval, "reach_digest") {
		t.Fatal("a message's element does not hold its body")
	}
}
