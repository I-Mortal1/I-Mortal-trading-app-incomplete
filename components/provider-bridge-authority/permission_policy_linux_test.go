//go:build linux && !android

package bridgeauthority

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// I_Mortal public-only local permission regressions. No signer or key fixture.
func TestReplayPermissionPolicy(t *testing.T) {
	for _, mode := range []uint32{01700, 02700, 04700, 07700, 0500} {
		t.Run(fmt.Sprintf("constructor-%04o", mode), func(t *testing.T) {
			dir := nonceDiskDir(t)
			if err := unix.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			defer unix.Chmod(dir, 0700)
			b, err := NewControlHostDirectoryBurner(dir)
			if b != nil {
				b.Close()
			}
			if err == nil {
				t.Fatal("noncanonical directory permissions accepted")
			}
		})
	}
	for _, mode := range []uint32{01700, 02700, 04700, 07700} {
		t.Run(fmt.Sprintf("directory-drift-%04o", mode), func(t *testing.T) {
			dir := nonceDiskDir(t)
			b, err := NewControlHostDirectoryBurner(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			if err := unix.Chmod(dir, mode); err != nil {
				t.Fatal(err)
			}
			defer unix.Chmod(dir, 0700)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil {
				t.Fatal("directory permission drift accepted")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("rejected directory created storage records")
			}
		})
	}
	for _, mode := range []uint32{01600, 02600, 04600, 07600} {
		t.Run(fmt.Sprintf("fence-drift-%04o", mode), func(t *testing.T) {
			dir := nonceDiskDir(t)
			b, err := NewControlHostDirectoryBurner(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			path := filepath.Join(dir, ".nonce-state")
			if err := os.WriteFile(path, nonceFenceClean[:], 0600); err != nil {
				t.Fatal(err)
			}
			if err := unix.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if b.BurnControlHostNonce(ctx, [32]byte{1}, [32]byte{2}) == nil || !b.poisoned {
				t.Fatal("noncanonical fence not quarantined")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatal("rejected fence created nonce records")
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != string(nonceFenceClean[:]) {
				t.Fatal("rejected fence was rewritten")
			}
		})
	}
}
