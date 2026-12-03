// I_Mortal operator closure-link fixture only; never packaged as a service.
package main

import (
	"context"
	"crypto/sha256"
	"golang.org/x/sys/unix"
	store "imortal.local/staged-replay-store"
	"os"
	"time"
)

func number(s string) int {
	n := 0
	if len(s) == 0 || len(s) > 10 {
		panic("public fixture number")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			panic("public fixture number")
		}
		n = n*10 + int(c-'0')
	}
	return n
}
func main() {
	if len(os.Args) != 2 || number(os.Args[1]) != 4 {
		panic("fixed fixture socket")
	}
	fd := 4
	if _, e := unix.FcntlInt(4, unix.F_SETFD, unix.FD_CLOEXEC); e != nil {
		panic(e)
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		panic("stat")
	}
	creator, e := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil {
		panic(e)
	}
	data := make([]byte, 32)
	n, e := os.Stdin.Read(data)
	if e != nil || n < 2 || data[n-1] != '\n' {
		panic("public writer PID")
	}
	writer := number(string(data[:n-1]))
	pin := store.IPCPin{Device: uint64(st.Dev), Inode: st.Ino, Creator: *creator, Peer: unix.Ucred{Pid: int32(writer), Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}, Scope: [32]byte{1}}
	if _, e := unix.FcntlInt(5, unix.F_SETFD, unix.FD_CLOEXEC); e != nil {
		panic(e)
	}
	var directory unix.Stat_t
	if unix.Fstat(5, &directory) != nil {
		panic("directory")
	}
	dp := store.DirectoryPin{Device: uint64(directory.Dev), Inode: directory.Ino, UID: directory.Uid, GID: directory.Gid}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p := store.ReplayBootstrap{Epoch: 8, CreatedAt: 1000, ExpiresAt: 1005, Socket: pin, Directory: dp, Runtime: [32]byte{2}, Policy: [32]byte{3}}
	raw, e := store.EncodeReplayBootstrap(p)
	if e != nil {
		panic("public encoding")
	}
	expected := sha256.Sum256(raw[:])
	prepared, e := store.PreparePinnedReplayBootstrap(ctx, p, expected, func() (uint64, error) { return 1002, nil })
	if e != nil || prepared < 0 || prepared == 4 || prepared == 5 {
		panic("live pinned preparation")
	}
	var observed [208]byte
	if n, e := unix.Pread(prepared, observed[:], 0); e != nil || n != 208 || observed != raw {
		panic("pinned sealed bytes")
	}
	if unix.Close(prepared) != nil {
		panic("fixture prepared close")
	}
	b, e := store.NewLocalDirectoryBurnerFromFD5(dp)
	if e != nil {
		panic(e)
	}
	defer b.Close()
	var server store.IPCServer
	if server.ServeOnce(ctx, fd, pin, b, func() (uint64, error) { return 1002, nil }) != nil {
		panic("fixture denied")
	}
	os.Stdout.Write([]byte("{\"passed\":true}\n"))
}
