//go:build linux && !android

package stagedreplay

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"golang.org/x/sys/unix"
	"strconv"
	"sync/atomic"
	"time"
)

const replayBootstrapSeals = unix.F_SEAL_SEAL | unix.F_SEAL_SHRINK |
	unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_EXEC

// IPCPin is independently enrolled bootstrap metadata, never request-derived.
// Peer is the actual SCM_CREDENTIALS writer; Creator is SO_PEERCRED's creator.
// Scope is a dedicated staged replay channel binding, not a wallet key.
type IPCPin struct {
	Device, Inode uint64
	Creator, Peer unix.Ucred
	Scope         [32]byte
}

// IPCServer serves exactly one packet on a bootstrap-owned nonblocking Unix
// SEQPACKET/PASSCRED FD. No listener, path lookup, shell, env or credential API.
// Bootstrap alone supplies the descriptor/pin; never expose this to app agents.
// Local storage is NOT replicated/rollback-resistant production acceptance.
type IPCServer struct{ used atomic.Bool }

func ipcPinned(fd int, p IPCPin) bool {
	if fd < 0 || p.Device == 0 || p.Inode == 0 || p.Creator.Pid <= 0 || p.Peer.Pid <= 0 || p.Creator.Uid == 0 || p.Creator.Gid == 0 || p.Peer.Uid == 0 || p.Peer.Gid == 0 || p.Scope == ([32]byte{}) {
		return false
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != p.Creator.Uid || st.Gid != p.Creator.Gid || uint64(st.Dev) != p.Device || st.Ino != p.Inode {
		return false
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if e != nil || flags&unix.FD_CLOEXEC == 0 {
		return false
	}
	flags, e = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil || flags&unix.O_NONBLOCK == 0 {
		return false
	}
	typ, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if e != nil || typ != unix.SOCK_SEQPACKET {
		return false
	}
	pass, e := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_PASSCRED)
	if e != nil || pass != 1 {
		return false
	}
	peer, e := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || *peer != p.Creator {
		return false
	}
	address, e := unix.Getpeername(fd)
	_, ok := address.(*unix.SockaddrUnix)
	return e == nil && ok
}
func ipcWait(ctx context.Context, fd int, events int16) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		deadline, ok := ctx.Deadline()
		left := time.Until(deadline)
		if !ok || left <= 0 || left > 5*time.Second {
			return false
		}
		ms := int((left + time.Millisecond - 1) / time.Millisecond)
		if ms > 20 {
			ms = 20
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: events}}
		n, e := unix.Poll(poll, ms)
		if e == unix.EINTR {
			continue
		}
		if e != nil || poll[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
			return false
		}
		if n > 0 && poll[0].Revents&events != 0 {
			return true
		}
	}
}

// ServeOnce consumes the attempt even on malformed input or uncertain storage.
// clock is mandatory independently trusted UTC seconds; it is not learned from
// the packet. External containment bounds a blocked clock/storage call. A reply
// lost after commit never refunds the burn. All requests are public fixed fields.
func (s *IPCServer) ServeOnce(ctx context.Context, fd int, p IPCPin, store *LocalDirectoryBurner, clock func() (uint64, error)) error {
	if s == nil || s.used.Swap(true) || ctx == nil || store == nil || clock == nil || unix.Geteuid() == 0 || unix.Getgid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second || !ipcPinned(fd, p) || !ipcWait(ctx, fd, unix.POLLIN) {
		return ErrDenied
	}
	request := make([]byte, 144)
	ancillary := make([]byte, unix.CmsgSpace(12)+unix.CmsgSpace(4*16))
	n, oob, flags, _, err := unix.Recvmsg(fd, request, ancillary, unix.MSG_DONTWAIT|unix.MSG_CMSG_CLOEXEC)
	if err != nil {
		return ErrDenied
	}
	messages, parseErr := unix.ParseSocketControlMessage(ancillary[:oob])
	valid := parseErr == nil
	credentials := 0
	for _, message := range messages {
		if message.Header.Level == unix.SOL_SOCKET && message.Header.Type == unix.SCM_RIGHTS {
			rights, e := unix.ParseUnixRights(&message)
			if e == nil {
				for _, received := range rights {
					unix.Close(received)
				}
			}
			valid = false
			continue
		}
		cred, e := unix.ParseUnixCredentials(&message)
		if e != nil || cred == nil || *cred != p.Peer {
			valid = false
		} else {
			credentials++
		}
	}
	if !valid || credentials != 1 || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || n != 144 || string(request[:8]) != "IMBR0001" || string(request[8:40]) != string(p.Scope[:]) || !ipcPinned(fd, p) {
		return ErrDenied
	}
	var key, digest [32]byte
	copy(key[:], request[40:72])
	copy(digest[:], request[72:104])
	expires := binary.BigEndian.Uint64(request[104:112])
	var challenge [32]byte
	copy(challenge[:], request[112:144])
	if ctx.Err() != nil {
		return ErrDenied
	}
	now, e := clock()
	if e != nil || now == 0 || now > uint64(1<<63-16) || expires <= now || expires > now+15 || key == ([32]byte{}) || digest == ([32]byte{}) || challenge == ([32]byte{}) || ctx.Err() != nil {
		return ErrDenied
	}
	// Reject pipelined packets; this descriptor is dedicated to one burn.
	extra := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if _, e := unix.Poll(extra, 0); e != nil || extra[0].Revents != 0 {
		return ErrDenied
	}
	if store.Burn(ctx, key, digest) != nil || ctx.Err() != nil {
		return ErrDenied
	}
	before := now
	now, e = clock()
	if e != nil || now < before || now >= expires || !ipcPinned(fd, p) || !ipcWait(ctx, fd, unix.POLLOUT) {
		return ErrDenied
	}
	response := make([]byte, 48)
	copy(response, "IMBA0001")
	hash := sha256.Sum256(request)
	copy(response[8:40], hash[:])
	binary.BigEndian.PutUint32(response[40:44], 1)
	if !ipcPinned(fd, p) || ctx.Err() != nil || unix.Sendmsg(fd, response, nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL) != nil || ctx.Err() != nil {
		return ErrDenied
	}
	return nil
}

// ReplayBootstrap is public prepared metadata, not attestation or admission.
// Socket describes fixed FD4; Directory describes fixed FD5 in the future
// independently measured service. Runtime/Policy are expected public digests.
type ReplayBootstrap struct {
	Epoch, CreatedAt, ExpiresAt uint64
	Socket                      IPCPin
	Directory                   DirectoryPin
	Runtime, Policy             [32]byte
}

// EncodeReplayBootstrap is I_Mortal trusted preparation of PUBLIC metadata only.
// It has no filesystem, environment, credential, key or descriptor operations.
// A canonical encoding proves neither freshness nor the truth/approval of any
// runtime, identity or storage claim. The independently measured issuer must
// still observe/enroll these facts and provide the sealed FD3 handoff; this API
// never creates a signer, memfd, approval, session or production entry point.
// Actor-dependent and trusted-time checks remain mandatory in the loader.
// Input is copied by value; every denial returns an entirely zero output.
func EncodeReplayBootstrap(p ReplayBootstrap) ([208]byte, error) {
	var raw [208]byte
	if p.Epoch == 0 || p.Epoch > uint64(1<<63-1) || p.CreatedAt == 0 || p.CreatedAt > uint64(1<<63-16) || p.ExpiresAt <= p.CreatedAt || p.ExpiresAt > p.CreatedAt+15 || p.Socket.Device == 0 || p.Socket.Inode == 0 || p.Socket.Creator.Pid <= 0 || p.Socket.Peer.Pid <= 0 || p.Socket.Creator.Uid == 0 || p.Socket.Creator.Gid == 0 || p.Socket.Peer.Uid == 0 || p.Socket.Peer.Gid == 0 || p.Socket.Scope == ([32]byte{}) || p.Directory.Device == 0 || p.Directory.Inode == 0 || p.Directory.UID == 0 || p.Directory.GID == 0 || p.Runtime == ([32]byte{}) || p.Policy == ([32]byte{}) || p.Runtime == p.Policy {
		return raw, ErrDenied
	}
	copy(raw[:8], "IMBC0001")
	wide := [...]struct {
		offset int
		value  uint64
	}{{8, p.Epoch}, {16, p.CreatedAt}, {24, p.ExpiresAt}, {32, p.Socket.Device}, {40, p.Socket.Inode}, {104, p.Directory.Device}, {112, p.Directory.Inode}}
	for _, field := range wide {
		binary.BigEndian.PutUint64(raw[field.offset:field.offset+8], field.value)
	}
	narrow := [...]struct {
		offset int
		value  uint32
	}{{48, uint32(p.Socket.Creator.Pid)}, {52, p.Socket.Creator.Uid}, {56, p.Socket.Creator.Gid}, {60, uint32(p.Socket.Peer.Pid)}, {64, p.Socket.Peer.Uid}, {68, p.Socket.Peer.Gid}, {120, p.Directory.UID}, {124, p.Directory.GID}}
	for _, field := range narrow {
		binary.BigEndian.PutUint32(raw[field.offset:field.offset+4], field.value)
	}
	copy(raw[72:104], p.Socket.Scope[:])
	copy(raw[128:160], p.Runtime[:])
	copy(raw[160:192], p.Policy[:])
	return raw, nil
}

// PrepareSealedReplayBootstrap is I_Mortal TRUSTED bootstrap preparation only,
// never an app/model/browser/FFI operation. It creates only its own anonymous
// PUBLIC 208-byte configuration, with no caller-selected path, FD or flags.
// expected is an externally supplied public commitment, not authority learned
// from this function. Matching it grants no runtime, namespace or signing rights.
// The returned FD is readonly, CLOEXEC, mode0400, fully sealed and owned by the
// current nonroot UID/GID. Caller owns/closes it; no fixed FD3 is overwritten or
// admitted here. A separately measured issuer must transfer it in an approved
// launch. Clock/currentness, peer identity and production admission stay external.
// Failures return -1 and attempt each owned close once, never retry uncertain
// closes. External retirement must contain unexpected kernel/cleanup failures.
func PrepareSealedReplayBootstrap(p ReplayBootstrap, expected [32]byte) (int, error) {
	if expected == ([32]byte{}) || unix.Geteuid() == 0 || unix.Getegid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() || p.Directory.UID != uint32(unix.Geteuid()) || p.Directory.GID != uint32(unix.Getegid()) {
		return -1, ErrDenied
	}
	raw, err := EncodeReplayBootstrap(p)
	if err != nil || sha256.Sum256(raw[:]) != expected {
		return -1, ErrDenied
	}
	writer, err := unix.MemfdCreate("imortal-public-replay-bootstrap", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return -1, ErrDenied
	}
	reader, directory := -1, -1
	closeOwned := func(fd *int) bool {
		if *fd < 0 {
			return true
		}
		owned := *fd
		*fd = -1
		return unix.Close(owned) == nil
	}
	defer func() { closeOwned(&reader); closeOwned(&directory); closeOwned(&writer) }()
	if writer < 3 {
		return -1, ErrDenied
	}
	if n, e := unix.Write(writer, raw[:]); e != nil || n != len(raw) || unix.Fchmod(writer, 0400) != nil {
		return -1, ErrDenied
	}
	seals := replayBootstrapSeals
	if _, e := unix.FcntlInt(uintptr(writer), unix.F_ADD_SEALS, seals); e != nil {
		return -1, ErrDenied
	}
	var original unix.Stat_t
	if unix.Fstat(writer, &original) != nil {
		return -1, ErrDenied
	}
	directory, err = unix.Open("/proc/self/fd", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	var proc unix.Statfs_t
	if err != nil || directory < 3 || unix.Fstatfs(directory, &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
		return -1, ErrDenied
	}
	reader, err = unix.Openat(directory, strconv.Itoa(writer), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil || reader < 3 {
		return -1, ErrDenied
	}
	valid := func(fd int, readonly bool) bool {
		var st unix.Stat_t
		var fs unix.Statfs_t
		flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
		if e != nil || flags&unix.FD_CLOEXEC == 0 {
			return false
		}
		mode, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
		if e != nil || mode&unix.O_PATH != 0 || readonly && mode&unix.O_ACCMODE != unix.O_RDONLY {
			return false
		}
		actualSeals, e := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
		return e == nil && actualSeals == seals && unix.Fstat(fd, &st) == nil && st.Dev == original.Dev && st.Ino == original.Ino && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0400 && st.Uid == uint32(unix.Geteuid()) && st.Gid == uint32(unix.Getegid()) && st.Nlink == 0 && st.Size == 208 && unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.TMPFS_MAGIC
	}
	if !valid(writer, false) || !valid(reader, true) {
		return -1, ErrDenied
	}
	var observed [208]byte
	if n, e := unix.Pread(reader, observed[:], 0); e != nil || n != len(observed) || observed != raw || sha256.Sum256(observed[:]) != expected || !valid(reader, true) || !valid(writer, false) {
		return -1, ErrDenied
	}
	if !closeOwned(&writer) || !closeOwned(&directory) || !valid(reader, true) {
		return -1, ErrDenied
	}
	result := reader
	reader = -1
	return result, nil
}

// PreparePinnedReplayBootstrap is I_Mortal trusted preparation ONLY, never a
// request callback, model tool or FFI. It checks the inherited fixed socket FD4
// and directory FD5 against independently supplied PUBLIC pins, then prepares
// an anonymous sealed descriptor. It does not install FD3, transfer descriptors,
// read ledger records, write storage, attest namespaces or admit a runtime.
// clock must be trusted compiled code, not a plugin or request-derived function.
// External containment must bound clock/kernel stalls. Metadata agreement and
// freshness do not establish independent authorization or rollback resistance.
// Caller owns the returned handle; borrowed FD4/FD5 are never closed here.
func PreparePinnedReplayBootstrap(ctx context.Context, p ReplayBootstrap, expected [32]byte, clock func() (uint64, error)) (int, error) {
	if unix.Geteuid() == 0 || unix.Getegid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() || ctx == nil || clock == nil || ctx.Err() != nil || expected == ([32]byte{}) || p.Socket.Creator.Pid == int32(unix.Getpid()) || p.Socket.Peer.Pid == int32(unix.Getpid()) {
		return -1, ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return -1, ErrDenied
	}
	raw, e := EncodeReplayBootstrap(p)
	if e != nil || sha256.Sum256(raw[:]) != expected {
		return -1, ErrDenied
	}
	last := uint64(0)
	check := func() bool {
		if ctx.Err() != nil || !ipcPinned(4, p.Socket) || !directoryPinned(5, p.Directory) || ctx.Err() != nil {
			return false
		}
		now, err := clock()
		if err != nil || now == 0 || now < last || now < p.CreatedAt || now >= p.ExpiresAt || ctx.Err() != nil || !ipcPinned(4, p.Socket) || !directoryPinned(5, p.Directory) || ctx.Err() != nil {
			return false
		}
		last = now
		return true
	}
	if !check() {
		return -1, ErrDenied
	}
	fd, e := PrepareSealedReplayBootstrap(p, expected)
	if e != nil {
		return -1, ErrDenied
	}
	var before, after unix.Stat_t
	valid := unix.Fstat(fd, &before) == nil && check() && unix.Fstat(fd, &after) == nil &&
		before.Dev == after.Dev && before.Ino == after.Ino && before.Mode == after.Mode &&
		before.Uid == after.Uid && before.Gid == after.Gid && before.Nlink == after.Nlink &&
		before.Size == after.Size && before.Mtim == after.Mtim && before.Ctim == after.Ctim
	flags, flagErr := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	mode, modeErr := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if !valid || flagErr != nil || flags&unix.FD_CLOEXEC == 0 || modeErr != nil || mode&unix.O_ACCMODE != unix.O_RDONLY || mode&unix.O_PATH != 0 || ctx.Err() != nil {
		// Close once; external containment handles uncertain cleanup.
		unix.Close(fd)
		return -1, ErrDenied
	}
	return fd, nil
}

// LoadReplayBootstrapFromFD3 is I_Mortal trusted bootstrap ONLY. expected must
// be independently admitted, never a hash learned from this file/request. now
// must come from independently trusted UTC. No filesystem path/env/key input.
// A matching sealed file establishes integrity, NOT the truth/currentness of its
// claims, observed runtime, approval, storage durability or permission to serve.
// Pread preserves the caller offset/FD; exact 208-byte IMBC0001 public wire.
func LoadReplayBootstrapFromFD3(expected [32]byte, now uint64) (ReplayBootstrap, error) {
	denied := func() (ReplayBootstrap, error) { return ReplayBootstrap{}, ErrDenied }
	if expected == ([32]byte{}) || now == 0 || now > uint64(1<<63-16) || unix.Geteuid() == 0 || unix.Getegid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() {
		return denied()
	}
	snapshot := func() (unix.Stat_t, bool) {
		var st unix.Stat_t
		var fs unix.Statfs_t
		flags, e := unix.FcntlInt(3, unix.F_GETFD, 0)
		if e != nil || flags&unix.FD_CLOEXEC == 0 {
			return st, false
		}
		mode, e := unix.FcntlInt(3, unix.F_GETFL, 0)
		if e != nil || mode&unix.O_ACCMODE != unix.O_RDONLY || mode&unix.O_PATH != 0 {
			return st, false
		}
		seals, e := unix.FcntlInt(3, unix.F_GET_SEALS, 0)
		if e != nil || seals != replayBootstrapSeals {
			return st, false
		}
		if unix.Fstat(3, &st) != nil {
			return st, false
		}
		return st, st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0400 && st.Uid == uint32(unix.Geteuid()) && st.Gid == uint32(unix.Getegid()) && st.Nlink == 0 && st.Size == 208 && unix.Fstatfs(3, &fs) == nil && fs.Type == unix.TMPFS_MAGIC
	}
	before, ok := snapshot()
	if !ok {
		return denied()
	}
	raw := make([]byte, 208)
	n, e := unix.Pread(3, raw, 0)
	if e != nil || n != 208 || sha256.Sum256(raw) != expected {
		return denied()
	}
	after, ok := snapshot()
	if !ok || before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Nlink != after.Nlink || before.Uid != after.Uid || before.Gid != after.Gid || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return denied()
	}
	if string(raw[:8]) != "IMBC0001" {
		return denied()
	}
	for _, b := range raw[192:] {
		if b != 0 {
			return denied()
		}
	}
	p := ReplayBootstrap{Epoch: binary.BigEndian.Uint64(raw[8:16]), CreatedAt: binary.BigEndian.Uint64(raw[16:24]), ExpiresAt: binary.BigEndian.Uint64(raw[24:32])}
	p.Socket.Device = binary.BigEndian.Uint64(raw[32:40])
	p.Socket.Inode = binary.BigEndian.Uint64(raw[40:48])
	u := func(at int) uint32 { return binary.BigEndian.Uint32(raw[at : at+4]) }
	p.Socket.Creator = unix.Ucred{Pid: int32(u(48)), Uid: u(52), Gid: u(56)}
	p.Socket.Peer = unix.Ucred{Pid: int32(u(60)), Uid: u(64), Gid: u(68)}
	copy(p.Socket.Scope[:], raw[72:104])
	p.Directory = DirectoryPin{Device: binary.BigEndian.Uint64(raw[104:112]), Inode: binary.BigEndian.Uint64(raw[112:120]), UID: u(120), GID: u(124)}
	copy(p.Runtime[:], raw[128:160])
	copy(p.Policy[:], raw[160:192])
	canonical, encodeErr := EncodeReplayBootstrap(p)
	if encodeErr != nil || string(raw) != string(canonical[:]) || now < p.CreatedAt || now >= p.ExpiresAt || p.Socket.Creator.Pid == int32(unix.Getpid()) || p.Socket.Peer.Pid == int32(unix.Getpid()) || p.Directory.UID != uint32(unix.Geteuid()) || p.Directory.GID != uint32(unix.Getegid()) {
		return denied()
	}
	return p, nil
}

// BootstrapIPCServer composes the fixed FD3/FD4/FD5 handoff for a trusted,
// independently measured supervisor. It is not a production entry point and
// must never be exposed as an app/model/FFI operation. A supervisor must supply
// independently enrolled expected metadata, trusted UTC and a currentness port
// that checks actual runtime/containment, storage and independent authorization.
// There is deliberately no accepting default or metadata-only admission.
type BootstrapIPCServer struct{ used atomic.Bool }

// ServePreparedOnce consumes one attempt, including invalid/missing authority.
// current receives public metadata by value. It must be trusted compiled code,
// never a request callback/plugin. Currentness and sealed metadata are checked
// before storage is opened and again on both sides of a persistent burn through
// ServeOnce's mandatory clock calls. Lost/denied replies never refund a burn.
// External containment must bound blocked authority/clock/storage calls. Caller
// descriptors 3/4/5 are borrowed and preserved; only the new store handle closes.
func (s *BootstrapIPCServer) ServePreparedOnce(ctx context.Context, expected [32]byte, clock func() (uint64, error), current func(context.Context, ReplayBootstrap) error) (result error) {
	if s == nil || s.used.Swap(true) || unix.Geteuid() == 0 || unix.Getegid() == 0 || unix.Getuid() != unix.Geteuid() || unix.Getgid() != unix.Getegid() || ctx == nil || expected == ([32]byte{}) || clock == nil || current == nil || ctx.Err() != nil {
		return ErrDenied
	}
	deadline, ok := ctx.Deadline()
	if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > 5*time.Second {
		return ErrDenied
	}
	now, err := clock()
	if err != nil {
		return ErrDenied
	}
	prepared, err := LoadReplayBootstrapFromFD3(expected, now)
	if err != nil || !ipcPinned(4, prepared.Socket) {
		return ErrDenied
	}
	last := now
	checkedClock := func() (uint64, error) {
		// Re-read both clock and immutable configuration around currentness. A
		// callback cannot extend expiry, substitute a descriptor or rewind time.
		for stage := 0; stage < 2; stage++ {
			if ctx.Err() != nil {
				return 0, ErrDenied
			}
			now, err := clock()
			if err != nil || now < last || ctx.Err() != nil {
				return 0, ErrDenied
			}
			actual, err := LoadReplayBootstrapFromFD3(expected, now)
			if err != nil || actual != prepared || !ipcPinned(4, prepared.Socket) || !directoryPinned(5, prepared.Directory) || ctx.Err() != nil {
				return 0, ErrDenied
			}
			last = now
			if stage == 0 && current(ctx, prepared) != nil {
				return 0, ErrDenied
			}
		}
		return last, nil
	}
	if _, err := checkedClock(); err != nil {
		return ErrDenied
	}
	store, err := NewLocalDirectoryBurnerFromFD5(prepared.Directory)
	if err != nil {
		return ErrDenied
	}
	defer func() {
		if store.Close() != nil {
			result = ErrDenied
		}
	}()
	var server IPCServer
	return server.ServeOnce(ctx, 4, prepared.Socket, store, checkedClock)
}
