package forward

import (
	"context"
	"testing"
	"time"
)

func TestAlreadyElapsedGrantWinsBeforeLocalTimerDelivery(t *testing.T) {
	caller := context.Background()
	expired := time.Now().Add(-time.Minute)
	// The upstream has returned the expiry status. The hop's timer delivery is
	// still pending, so Context.Cause cannot describe the ending yet.
	if !grantExpired(caller, context.Background(), expired) {
		t.Fatal("the upstream deadline masked the expired Work Context")
	}
	if grantExpired(caller, context.Background(), time.Now().Add(time.Minute)) {
		t.Fatal("a module deadline was misattributed to a valid Work Context")
	}
	earlier, cancel := context.WithDeadline(caller, expired.Add(-time.Minute))
	defer cancel()
	if grantExpired(earlier, context.Background(), expired) {
		t.Fatal("an earlier caller deadline was misattributed to the Work Context")
	}
}
