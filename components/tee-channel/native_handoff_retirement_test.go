package teechannel

import (
	"context"
	"sync/atomic"
	"testing"
)

// I_Mortal public lifecycle fixtures: no TPM, keys, sockets or TLS handshake.
func TestDeniedNativeHandoffRetiresOwnedSession(t *testing.T) {
	var canceled atomic.Int32
	session := &ServerSession{cancel: func() { canceled.Add(1) }}
	for attempt := 0; attempt < 2; attempt++ {
		if ServeNativeHandoff(context.Background(), -1, NativeHandoffPeer{}, NativeHandoffScope{}, session, nil) != ErrDenied {
			t.Fatal("invalid native handoff was admitted")
		}
		if !session.closed.Load() || canceled.Load() != 1 {
			t.Fatal("owned session was retained or retired more than once")
		}
	}
}

func TestDeniedNativeHandoffWithNilSession(t *testing.T) {
	if ServeNativeHandoff(nil, -1, NativeHandoffPeer{}, NativeHandoffScope{}, nil, nil) != ErrDenied {
		t.Fatal("nil native handoff was admitted")
	}
}
