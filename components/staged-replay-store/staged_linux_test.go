//go:build linux && !android

package stagedreplay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestStagedDomainAndReplayIdentity(t *testing.T) {
	var namespace, nonce [32]byte
	for i := range namespace {
		namespace[i] = 77
		nonce[i] = 1
	}
	key, e := NonceKey(namespace, nonce)
	if e != nil || hex.EncodeToString(key[:]) != "a3a5140299e47c0f461d1c40f94f9614b4e6b7ec7aa4a8b8bda62fed2c669cda" {
		t.Fatal("native/Python domain mismatch")
	}
	if k, e := NonceKey([32]byte{}, nonce); e == nil || k != ([32]byte{}) {
		t.Fatal("zero authority")
	}
	if _, e := NonceKey(namespace, [32]byte{}); e == nil {
		t.Fatal("zero nonce")
	}
	dir := nonceDiskDir(t)
	b, e := NewLocalDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if b.Burn(ctx, key, [32]byte{1}) != nil {
		t.Fatal("first burn")
	}
	if b.Close() != nil {
		t.Fatal("close")
	}
	data, e := os.ReadFile(filepath.Join(dir, hex.EncodeToString(key[:])))
	if e != nil || len(data) != 104 || string(data[:8]) != "IMSB0001" {
		t.Fatal("record format")
	}
	sum := sha256.Sum256(append([]byte("I_MORTAL:STAGED-RECEIVER-NONCE-RECORD:V1\x00"), data[:72]...))
	if string(sum[:]) != string(data[72:]) {
		t.Fatal("record domain")
	}
	b, e = NewLocalDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if b.Burn(ctx, key, [32]byte{2}) == nil {
		t.Fatal("changed request reused nonce")
	}
	namespace[0]++
	other, _ := NonceKey(namespace, nonce)
	if other == key || b.Burn(ctx, other, [32]byte{3}) != nil {
		t.Fatal("authority separation")
	}
}
func TestStagedRejectsMemoryAndMissingDeadline(t *testing.T) {
	memory, e := os.MkdirTemp("/dev/shm", "imortal-staged-replay-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.Remove(memory)
	if b, e := NewLocalDirectoryBurner(memory); b != nil || e == nil {
		t.Fatal("tmpfs accepted")
	}
	dir := nonceDiskDir(t)
	b, e := NewLocalDirectoryBurner(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if b.Burn(context.Background(), [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("missing deadline")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if b.Burn(ctx, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("long deadline")
	}
	cancel()
	if b.Burn(ctx, [32]byte{1}, [32]byte{2}) == nil {
		t.Fatal("cancelled")
	}
}

// Operator subprocess only: the Go runtime must see FD5 reserved at startup.
func TestStagedFixedDirectoryBootstrap(t *testing.T) {
	if mode := os.Getenv("IMORTAL_STAGED_DIR_FD_FIXTURE"); mode != "" {
		var st unix.Stat_t
		if unix.Fstat(5, &st) != nil {
			t.Fatal("inherited directory")
		}
		if mode != "no-cloexec" {
			if _, e := unix.FcntlInt(5, unix.F_SETFD, unix.FD_CLOEXEC); e != nil {
				t.Fatal(e)
			}
		}
		pin := DirectoryPin{Device: uint64(st.Dev), Inode: st.Ino, UID: st.Uid, GID: st.Gid}
		switch mode {
		case "wrong-inode":
			pin.Inode++
		case "wrong-device":
			pin.Device++
		case "wrong-uid":
			pin.UID++
		case "wrong-gid":
			pin.GID++
		case "zero-inode":
			pin.Inode = 0
		}
		b, e := NewLocalDirectoryBurnerFromFD5(pin)
		if mode != "success" {
			if b != nil || e == nil {
				t.Fatal("unsafe handoff accepted")
			}
			if unix.Fstat(5, &st) != nil {
				t.Fatal("caller FD consumed")
			}
			return
		}
		if e != nil {
			t.Fatal(e)
		}
		second, e := NewLocalDirectoryBurnerFromFD5(pin)
		if e != nil {
			t.Fatal(e)
		}
		defer second.Close()
		if b.fd == 5 || second.fd == 5 || b.fd == second.fd {
			t.Fatal("owned descriptor identity")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if unix.Flock(5, unix.LOCK_EX|unix.LOCK_NB) != nil {
			t.Fatal("bootstrap lock")
		}
		if b.Burn(ctx, [32]byte{21}, [32]byte{22}) == nil {
			t.Fatal("duplicated open-description bypassed lock")
		}
		if unix.Flock(5, unix.LOCK_UN) != nil {
			t.Fatal("unlock")
		}
		if unix.Flock(b.fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
			t.Fatal("owned lock")
		}
		if second.Burn(ctx, [32]byte{21}, [32]byte{22}) == nil {
			t.Fatal("independent handle bypassed lock")
		}
		if unix.Flock(b.fd, unix.LOCK_UN) != nil {
			t.Fatal("unlock")
		}
		if second.Burn(ctx, [32]byte{21}, [32]byte{22}) != nil {
			t.Fatal("persistent burn")
		}
		if b.Burn(ctx, [32]byte{21}, [32]byte{23}) == nil {
			t.Fatal("replay")
		}
		if b.Close() != nil || unix.Fstat(5, &st) != nil {
			t.Fatal("caller FD not preserved")
		}
		return
	}
	for _, mode := range []string{"success", "wrong-inode", "wrong-device", "wrong-uid", "wrong-gid", "zero-inode", "no-cloexec", "public-directory", "opath", "tmpfs", "regular-file"} {
		t.Run(mode, func(t *testing.T) {
			dir := nonceDiskDir(t)
			if mode == "public-directory" {
				if os.Chmod(dir, 0755) != nil {
					t.Fatal("chmod")
				}
			}
			if mode == "tmpfs" {
				var e error
				dir, e = os.MkdirTemp("/dev/shm", "imortal-staged-dir-")
				if e != nil {
					t.Fatal(e)
				}
				defer os.Remove(dir)
			}
			flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
			if mode == "opath" {
				flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
			}
			if mode == "regular-file" {
				dir = filepath.Join(dir, "public-fixture")
				if os.WriteFile(dir, []byte("public"), 0700) != nil {
					t.Fatal("fixture")
				}
				flags = unix.O_RDONLY | unix.O_CLOEXEC
			}
			fd, e := unix.Open(dir, flags, 0)
			if e != nil {
				t.Fatal(e)
			}
			file := os.NewFile(uintptr(fd), "public-bootstrap-fixture")
			defer file.Close()
			null, e := os.Open("/dev/null")
			if e != nil {
				t.Fatal(e)
			}
			defer null.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestStagedFixedDirectoryBootstrap$")
			cmd.Env = append(os.Environ(), "IMORTAL_STAGED_DIR_FD_FIXTURE="+mode)
			cmd.ExtraFiles = []*os.File{null, null, file}
			if out, e := cmd.CombinedOutput(); e != nil {
				t.Fatalf("fixed descriptor fixture %v %s", e, out)
			}
		})
	}
}
