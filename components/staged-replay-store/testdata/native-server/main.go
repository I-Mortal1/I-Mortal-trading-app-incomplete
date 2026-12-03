// I_Mortal operator fixture only. Not a production listener or bootstrap.
package main

import (
	"bufio"
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	store "imortal.local/staged-replay-store"
	"os"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		panic("fixture args")
	}
	fd, e := strconv.Atoi(os.Args[1])
	if e != nil {
		panic(e)
	}
	if _, e := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); e != nil {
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
	var writer int32
	if _, e := fmt.Fscan(bufio.NewReader(os.Stdin), &writer); e != nil {
		panic(e)
	}
	pin := store.IPCPin{Device: uint64(st.Dev), Inode: st.Ino, Creator: *creator, Peer: unix.Ucred{Pid: writer, Uid: uint32(os.Getuid()), Gid: uint32(os.Getgid())}, Scope: [32]byte{1}}
	b, e := store.NewLocalDirectoryBurner(os.Args[2])
	if e != nil {
		panic(e)
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var server store.IPCServer
	if server.ServeOnce(ctx, fd, pin, b, func() (uint64, error) { return 1002, nil }) != nil {
		panic("fixture denied")
	}
	fmt.Println("{\"passed\":true}")
}
