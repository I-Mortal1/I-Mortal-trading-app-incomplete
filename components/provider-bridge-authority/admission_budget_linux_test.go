//go:build linux && !android

package bridgeauthority

import (
	"context"
	"os"
	"testing"
	"time"
)

// I_Mortal public-only admission/backpressure fixture; no signing or secret input.
func TestReplayBusyHandleDeniesWithoutQueue(t *testing.T) {
	dir := nonceDiskDir(t)
	b, err := NewControlHostDirectoryBurner(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b.mu.Lock()
	result := make(chan error, 1)
	go func() { result <- b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) }()
	// The result must arrive while the mutex is still held. This timeout only
	// bounds the test; it is not a claimed production latency guarantee.
	select {
	case err := <-result:
		b.mu.Unlock()
		if err == nil {
			t.Fatal("busy handle authorized a reservation")
		}
	case <-time.After(250 * time.Millisecond):
		cancel()
		b.mu.Unlock()
		select {
		case <-result:
		case <-time.After(time.Second):
			t.Fatal("queued caller did not retire")
		}
		t.Fatal("busy handle queued instead of denying")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("rejected contention changed storage")
	}
	// Contention before admission does not damage the store or consume a nonce.
	if err := b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}); err != nil {
		t.Fatal("fresh uncontended reservation failed", err)
	}
}
