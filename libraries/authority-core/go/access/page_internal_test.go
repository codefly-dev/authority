package access

import (
	"strings"
	"testing"
)

// A page token has one spelling, the one encodePage writes: canonical
// unpadded base64url. It is no credential (every page verifies the
// capability again), and it is still a caller's bytes.
func TestAPageTokenHasOneSpelling(t *testing.T) {
	issued := encodePage(pageToken{Digest: "dd", Revision: 7, From: 2})
	if got, err := decodePage(issued); err != nil || got.Revision != 7 || got.From != 2 {
		t.Fatalf("the token as issued: %+v %v", got, err)
	}
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	if len(issued)%4 == 0 {
		t.Fatalf("the fixture needs unused bits in its last character: %q", issued)
	}
	last := len(issued) - 1
	for name, respelled := range map[string]string{
		"a line feed inside it":      issued[:3] + "\n" + issued[3:],
		"a carriage return after it": issued + "\r",
		"padding":                    issued + strings.Repeat("=", 4-len(issued)%4),
		"nonzero unused bits":        issued[:last] + string(alphabet[strings.IndexByte(alphabet, issued[last])^1]),
	} {
		if _, err := decodePage(respelled); err == nil {
			t.Errorf("%s: the token decodes", name)
		}
	}
}
