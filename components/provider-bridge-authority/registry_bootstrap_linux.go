//go:build linux && !android

package bridgeauthority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"golang.org/x/sys/unix"
	channel "imortal.local/tee-channel"
	"os"
	"sync/atomic"
	"time"
)

// Private fd parameter permits actual sealed-kernel-file unit fixtures. Public
// entry always uses fd4. Both success and denial close the owned descriptor.
func readExecutionRegistryBootstrap(ctx context.Context, fd int, s ExecutionRegistryBootstrapScope) (*ExecutionRegistryBootstrap, error) {
	if fd < 3 {
		return nil, channel.ErrDenied
	}
	file := os.NewFile(uintptr(fd), "execution-registry-public-bootstrap")
	if file == nil {
		return nil, channel.ErrDenied
	}
	defer file.Close()
	unix.CloseOnExec(fd)
	started := time.Now()
	if ctx == nil || ctx.Err() != nil || os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return nil, channel.ErrDenied
	}
	deadline, ok := ctx.Deadline()
	remaining := time.Until(deadline)
	if !ok || remaining <= 0 || remaining > 5*time.Second {
		return nil, channel.ErrDenied
	}
	for _, pin := range [][32]byte{s.FileDigest, s.ConfigurationDigest, s.BindingDigest, s.ExecutableDigest, s.SupervisorDigest, s.Nonce} {
		if pin == ([32]byte{}) {
			return nil, channel.ErrDenied
		}
	}
	if s.Epoch == 0 || s.Epoch >= 1<<63 || s.Now.Unix() <= 0 || s.Now.Unix() > 253402300799 || s.Peer.ActorPID <= 0 || s.Peer.CreatorPID <= 0 || s.Peer.ActorPID == s.Peer.CreatorPID || s.Peer.ActorPID == int32(os.Getpid()) || s.Peer.ActorUID == 0 || s.Peer.CreatorUID == 0 || s.Peer.CreatorPID != int32(os.Getppid()) {
		return nil, channel.ErrDenied
	}
	required := unix.F_SEAL_SEAL | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_WRITE
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	var before unix.Stat_t
	if err != nil || seals&required != required || unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 0 || before.Uid != uint32(os.Geteuid()) || before.Size < 1 || before.Size > 65536 {
		return nil, channel.ErrDenied
	}
	data := make([]byte, int(before.Size))
	if n, err := file.ReadAt(data, 0); err != nil || n != len(data) || ctx.Err() != nil || time.Since(started) >= 5*time.Second || sha256.Sum256(data) != s.FileDigest {
		return nil, channel.ErrDenied
	}
	body, err := executionDeviceCapsuleBody(data, s.DeviceIdentity)
	if err != nil {
		return nil, channel.ErrDenied
	}
	data = body
	// A normalized map rejects duplicate keys, whitespace, alternate escaping and
	// trailing JSON. Typed decoding additionally rejects unknown fields/types.
	var generic map[string]any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if decoder.Decode(&generic) != nil || len(generic) != 16 {
		return nil, channel.ErrDenied
	}
	for _, name := range []string{"protocol", "role", "configuration_digest", "channel_binding_digest", "executable_digest", "supervisor_digest", "nonce", "policy_epoch", "role_pid", "role_uid", "actor_pid", "actor_uid", "creator_pid", "creator_uid", "issued_at", "expires_at"} {
		if _, present := generic[name]; !present {
			return nil, channel.ErrDenied
		}
	}
	canonical, err := json.Marshal(generic)
	if err != nil || !bytes.Equal(canonical, data) {
		return nil, channel.ErrDenied
	}
	var wire executionBootstrapWire
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&wire) != nil {
		return nil, channel.ErrDenied
	}
	now := s.Now.Add(time.Since(started)).Unix()
	if wire.Protocol != "imortal-execution-registry-bootstrap-v1" || wire.Role != "imortal-execution-registry" || wire.Configuration != bootstrapHex(s.ConfigurationDigest) || wire.Binding != bootstrapHex(s.BindingDigest) || wire.Executable != bootstrapHex(s.ExecutableDigest) || wire.Supervisor != bootstrapHex(s.SupervisorDigest) || wire.Nonce != bootstrapHex(s.Nonce) || wire.Epoch != s.Epoch || wire.RolePID != int32(os.Getpid()) || wire.RoleUID != uint32(os.Geteuid()) || wire.ActorPID != s.Peer.ActorPID || wire.ActorUID != s.Peer.ActorUID || wire.CreatorPID != s.Peer.CreatorPID || wire.CreatorUID != s.Peer.CreatorUID || wire.Issued <= 0 || wire.Issued > now || wire.Expires <= now || wire.Expires > 253402300799 || wire.Expires-wire.Issued > 15 || now-wire.Issued > 5 {
		return nil, channel.ErrDenied
	}
	var after unix.Stat_t
	seals, err = unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || seals&required != required || unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Uid != after.Uid || before.Nlink != after.Nlink || s.Peer.CreatorPID != int32(os.Getppid()) || ctx.Err() != nil || time.Since(started) >= 5*time.Second {
		return nil, channel.ErrDenied
	}
	elapsed := time.Since(started)
	fresh := s.Now.Add(elapsed).Unix()
	if ctx.Err() != nil || elapsed >= 5*time.Second || wire.Expires <= fresh || fresh-wire.Issued > 5 {
		return nil, channel.ErrDenied
	}
	return &ExecutionRegistryBootstrap{deviceIdentity: s.DeviceIdentity, materialized: &atomic.Bool{}, until: started.Add(time.Unix(wire.Expires, 0).Sub(s.Now)), rolePID: os.Getpid(), roleUID: os.Geteuid(), configuration: s.ConfigurationDigest, binding: s.BindingDigest, executable: s.ExecutableDigest, supervisor: s.SupervisorDigest, nonce: s.Nonce, epoch: s.Epoch, peer: s.Peer}, nil
}

func bootstrapStillCurrent(b *ExecutionRegistryBootstrap) bool {
	return b != nil && !b.until.IsZero() && time.Now().Before(b.until) && b.rolePID == os.Getpid() && b.roleUID == os.Geteuid() && b.peer.CreatorPID == int32(os.Getppid())
}
