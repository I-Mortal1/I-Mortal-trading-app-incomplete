//go:build linux && !android

package teechannel

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWorkerImageMetadataPin(t *testing.T) {
	for _, mode := range []string{"unchanged", "permissions-restored", "hardlink", "timestamp"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "public-image")
			body := []byte("public synthetic launcher bytes")
			if e := os.WriteFile(path, body, 0600); e != nil {
				t.Fatal(e)
			}
			image, e := os.Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer image.Close()
			var before, after unix.Stat_t
			if unix.Fstat(int(image.Fd()), &before) != nil {
				t.Fatal("initial metadata unavailable")
			}
			switch mode {
			case "permissions-restored":
				if os.Chmod(path, 0644) != nil || os.Chmod(path, 0600) != nil {
					t.Fatal("mode fixture failed")
				}
			case "hardlink":
				if os.Link(path, path+"-alias") != nil {
					t.Fatal("link fixture failed")
				}
			case "timestamp":
				if os.Chtimes(path, time.Unix(1, 0), time.Unix(1, 0)) != nil {
					t.Fatal("timestamp fixture failed")
				}
			}
			current, e := os.ReadFile(path)
			if e != nil || sha256.Sum256(current) != sha256.Sum256(body) {
				t.Fatal("fixture content changed")
			}
			if unix.Fstat(int(image.Fd()), &after) != nil {
				t.Fatal("final metadata unavailable")
			}
			if sameWorkerImage(before, after) != (mode == "unchanged") {
				t.Fatal("same-content metadata substitution accepted")
			}
		})
	}
}
