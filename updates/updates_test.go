package updates

import (
	"context"
	"testing"
	"time"
)

func TestHubSnapshotReplayAndInvalidCursor(t *testing.T) {
	hub := NewHub[string]("test-secret-0123456789abcdef0123456789")
	c1 := hub.Publish("org-1", KindUpdated, "item-1")
	_ = hub.Publish("org-2", KindUpdated, "other-org")
	_ = hub.Publish("org-1", KindUpdated, "item-2")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// Replay after c1 should emit only item-2 for org-1.
	ch := hub.Subscribe(ctx, "org-1", c1)
	ev := <-ch
	if ev.Kind != KindUpdated || ev.Item != "item-2" {
		t.Fatalf("expected item-2 replay, got %+v", ev)
	}

	// Tampered cursor must immediately emit RESET and close.
	bad := hub.Subscribe(ctx, "org-1", "tampered.cursor")
	ev = <-bad
	if ev.Kind != KindReset {
		t.Fatalf("expected RESET for tampered cursor, got %+v", ev)
	}
	if _, open := <-bad; open {
		t.Fatalf("expected channel to close after RESET")
	}
}
