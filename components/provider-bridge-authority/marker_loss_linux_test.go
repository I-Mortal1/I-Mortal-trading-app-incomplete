//go:build linux && !android

package bridgeauthority

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// I_Mortal public-only damaged storage fixtures, never a production repair API.
func TestReplayMissingMarkerQuarantine(t *testing.T) {
	for _, mode := range []string{"existing-file", "existing-directory", "lost-after-burn"} {
		t.Run(mode, func(t *testing.T) {
			dir := nonceDiskDir(t)
			b, err := NewControlHostDirectoryBurner(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			switch mode {
			case "existing-file":
				if err := os.WriteFile(filepath.Join(dir, "public-record"), []byte("public fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			case "existing-directory":
				if err := os.Mkdir(filepath.Join(dir, "unexpected"), 0700); err != nil {
					t.Fatal(err)
				}
			case "lost-after-burn":
				if err := b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}); err != nil {
					t.Fatal(err)
				}
				// Test-only damage. Application/runtime storage has no unlink API.
				if err := os.Remove(filepath.Join(dir, ".nonce-state")); err != nil {
					t.Fatal(err)
				}
			}
			if b.BurnControlHostNonce(ctx, [32]byte{3}, [32]byte{4}) == nil || !b.poisoned {
				t.Fatal("missing marker in populated storage was reinitialized")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Fatal("damaged storage created a new nonce record")
			}
			marker, err := os.ReadFile(filepath.Join(dir, ".nonce-state"))
			if err != nil || len(marker) != 0 {
				t.Fatal("damaged storage marker was rewritten")
			}
			fresh, err := NewControlHostDirectoryBurner(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			if fresh.BurnControlHostNonce(ctx, [32]byte{5}, [32]byte{6}) == nil {
				t.Fatal("reopen bypassed quarantine")
			}
		})
	}
}
