package enforce

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/codefly-dev/authority/libraries/authority-client/go/workcontext"
)

// TrustSource reads the authority's published Work Context keys and issuer:
// checker.Trust of the interface's generated client.
type TrustSource func(ctx context.Context) (workcontext.Trust, error)

// How long a reading of the authority's keys is believed, and how soon a
// token that does not authenticate may cause another reading: a key the
// authority rotated to is learned on the first token it signs, and a flood
// of tokens naming unknown keys costs one read per KeysRetry.
const (
	KeysMaxAge = 5 * time.Minute
	KeysRetry  = 10 * time.Second
)

// Keys is the Authenticator that believes the authority's published keys,
// read through source. It reads them on the first call, again when the
// reading is older than KeysMaxAge, and once more when a token does not
// authenticate and the last reading is older than KeysRetry. While no
// reading can be made it authenticates nothing: every call is refused.
func Keys(source TrustSource) Authenticator { return &keys{source: source} }

type keys struct {
	source TrustSource
	// now is the wall clock; tests replace it.
	now func() time.Time

	mu    sync.Mutex
	trust workcontext.Trust
	read  time.Time
}

func (k *keys) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

func (k *keys) Authenticate(ctx context.Context, token, audience string) (*workcontext.Claims, error) {
	if k.source == nil {
		return nil, errors.New("no source of the authority's keys")
	}
	trust, read, err := k.current(ctx, KeysMaxAge)
	if err != nil {
		return nil, err
	}
	claims, err := workcontext.AuthenticateToken(token, audience, trust)
	if err == nil || k.clock().Sub(read) < KeysRetry {
		return claims, err
	}
	// The token may be signed by a key published since the last reading.
	if trust, _, rerr := k.current(ctx, 0); rerr == nil {
		return workcontext.AuthenticateToken(token, audience, trust)
	}
	return nil, err
}

// current is the reading in hand when it is younger than maxAge, or a fresh
// one. A failed reading leaves nothing believed past KeysMaxAge.
func (k *keys) current(ctx context.Context, maxAge time.Duration) (workcontext.Trust, time.Time, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.clock()
	if !k.read.IsZero() && maxAge > 0 && now.Sub(k.read) < maxAge {
		return k.trust, k.read, nil
	}
	trust, err := k.source(ctx)
	if err != nil {
		if !k.read.IsZero() && now.Sub(k.read) < KeysMaxAge {
			return k.trust, k.read, nil
		}
		return workcontext.Trust{}, time.Time{}, errors.New("the authority's published keys could not be read")
	}
	k.trust, k.read = trust, now
	return trust, now, nil
}
