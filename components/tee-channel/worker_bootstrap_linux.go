//go:build linux && !android

package teechannel

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// ValidateNativeWorkerBootstrap validates public bytes AFTER the supervisor's
// approval barrier. scope must come from the independent approved caller, never
// from wire. It does not read the barrier, launch a process, create an authority
// or replace the live per-message admission checks. channelFD must be the owned
// private SOCK_SEQPACKET endpoint; callers must not concurrently replace it.
func ValidateNativeWorkerBootstrap(wire []byte, channelFD int, scope NativeHandoffScope) (NativeWorkerBootstrap, error) {
	denied := NativeWorkerBootstrap{}
	if os.Geteuid() == 0 || channelFD < 0 || len(wire) == 0 || len(wire) > 2048 || !utf8.Valid(wire) ||
		scope.Grant == [32]byte{} || scope.InfoDigest == [32]byte{} {
		return denied, ErrDenied
	}
	// A struct decoder alone permits duplicate keys, including escaped aliases.
	// Parse the closed top-level field set before decoding bounded typed values.
	allowed := map[string]bool{"protocol": true, "native_pid": true, "native_uid": true,
		"worker_pid": true, "worker_uid": true, "creator_pid": true, "creator_uid": true,
		"grant_ref": true, "info_digest": true}
	d := json.NewDecoder(bytes.NewReader(wire))
	opening, e := d.Token()
	if e != nil || opening != json.Delim('{') {
		return denied, ErrDenied
	}
	seen := make(map[string]bool, len(allowed))
	for d.More() {
		token, e := d.Token()
		key, ok := token.(string)
		if e != nil || !ok || !allowed[key] || seen[key] {
			return denied, ErrDenied
		}
		seen[key] = true
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return denied, ErrDenied
		}
	}
	closing, e := d.Token()
	if e != nil || closing != json.Delim('}') || len(seen) != len(allowed) {
		return denied, ErrDenied
	}
	if _, e = d.Token(); e != io.EOF {
		return denied, ErrDenied
	}
	var body NativeWorkerBootstrap
	if json.Unmarshal(wire, &body) != nil || body.Protocol != "imortal-native-worker-bootstrap-v1" ||
		body.WorkerPID != int32(os.Getpid()) || body.WorkerUID != uint32(os.Geteuid()) ||
		body.NativePID <= 1 || body.NativePID != int32(os.Getppid()) ||
		body.NativeUID != uint32(os.Geteuid()) || body.CreatorPID != body.NativePID || body.CreatorUID != body.NativeUID ||
		body.GrantRef != hex.EncodeToString(scope.Grant[:]) || body.InfoDigest != hex.EncodeToString(scope.InfoDigest[:]) {
		return denied, ErrDenied
	}
	kind, e := unix.GetsockoptInt(channelFD, unix.SOL_SOCKET, unix.SO_TYPE)
	if e != nil || kind != unix.SOCK_SEQPACKET {
		return denied, ErrDenied
	}
	peer, e := unix.GetsockoptUcred(channelFD, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if e != nil || peer.Pid != body.NativePID || peer.Uid != body.NativeUID || int32(os.Getppid()) != body.NativePID {
		return denied, ErrDenied
	}
	return body, nil
}
