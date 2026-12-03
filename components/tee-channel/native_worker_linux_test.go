//go:build linux && !android

package teechannel

// Actual non-root process, mTLS and SCM credentials. All authority decisions,
// TPM signers and candidate enrollment are software fixtures, not deployment.
import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type workerAuthorityFixture struct {
	handoffAuthorityFixture
	mode     string
	launches atomic.Int32
	started  atomic.Int32
	pid      atomic.Int32
	stalled  chan struct{}
}

func (a *workerAuthorityFixture) AuthorizeHandoff(ctx context.Context, info ServerChannelInfo, peer NativeHandoffPeer, scope NativeHandoffScope, sequence uint32, command byte) error {
	if a.mode == "handoff-timeout" {
		<-a.stalled
		return ErrDenied
	}
	return a.handoffAuthorityFixture.AuthorizeHandoff(ctx, info, peer, scope, sequence, command)
}

func (a *workerAuthorityFixture) AuthorizeWorkerLaunch(ctx context.Context, _ ServerChannelInfo, _ NativeHandoffScope, p NativeWorkerLaunch) error {
	a.launches.Add(1)
	if a.mode == "launch-panic" {
		panic("synthetic-provider-private-error")
	}
	if a.mode == "launch-denied" {
		return errors.New("synthetic-provider-private-error")
	}
	if a.mode == "launch-timeout" {
		<-ctx.Done()
		return ErrDenied
	}
	if a.mode == "mutated-arguments" {
		p.Args[0] = "-invalid-provider-substitution"
	}
	return nil
}
func (a *workerAuthorityFixture) AuthorizeWorkerStarted(ctx context.Context, _ ServerChannelInfo, peer NativeHandoffPeer, _ NativeHandoffScope, _ NativeWorkerLaunch) error {
	a.started.Add(1)
	a.pid.Store(peer.ActorPID)
	if peer.ActorPID <= 0 || peer.ActorUID != uint32(os.Geteuid()) || peer.CreatorPID != int32(os.Getpid()) || peer.CreatorUID != uint32(os.Geteuid()) {
		return ErrDenied
	}
	if a.mode == "started-denied" {
		return ErrDenied
	}
	if a.mode == "started-timeout" {
		<-ctx.Done()
		return ErrDenied
	}
	return nil
}

func TestNativeWorkerSupervisedLifecycle(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("non-root acceptance required")
	}
	python, e := filepath.EvalSymlinks("/usr/bin/python3")
	if e != nil {
		t.Fatal(e)
	}
	image, e := os.ReadFile(python)
	if e != nil {
		t.Fatal(e)
	}
	root, e := filepath.Abs("../tee-wallet-custody")
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"ok", "launch-denied", "launch-panic", "launch-timeout", "started-denied", "started-timeout", "wrong-image", "wrong-info", "worker-timeout", "worker-exit", "mutated-arguments", "handoff-timeout"} {
		t.Run(mode, func(t *testing.T) {
			session, client, _, _, _, _ := serverSessionFixture(t)
			info, e := session.Info()
			if e != nil {
				t.Fatal(e)
			}
			digest, e := NativeHandoffInfoDigest(info)
			if e != nil {
				t.Fatal(e)
			}
			scope := NativeHandoffScope{InfoDigest: digest}
			scope.Grant[0] = 0x33
			a := &workerAuthorityFixture{mode: mode, stalled: make(chan struct{})}
			defer close(a.stalled)
			t.Setenv("IMORTAL_SYNTHETIC_PARENT_SECRET", "not-inherited")
			code := `import json,os,sys,time
assert 'IMORTAL_SYNTHETIC_PARENT_SECRET' not in os.environ
with os.fdopen(4,'rb') as pipe: body=pipe.read(2049)
assert 0<len(body)<=2048
p=json.loads(body)
assert set(p)=={'protocol','native_pid','native_uid','worker_pid','worker_uid','creator_pid','creator_uid','grant_ref','info_digest'}
assert p['protocol']=='imortal-native-worker-bootstrap-v1'
assert p['worker_pid']==os.getpid() and p['worker_uid']==os.geteuid()
assert p['creator_pid']==p['native_pid']==os.getppid() and p['creator_uid']==p['native_uid']==os.geteuid()
os.close(5)
os.write(1,b'synthetic-discarded-worker-output')
os.write(2,b'synthetic-discarded-worker-error')
if sys.argv[2]=='worker-timeout': time.sleep(10)
if sys.argv[2]=='worker-exit': raise SystemExit(7)
sys.path.insert(0,sys.argv[1])
from imortal_custody.native_tls_handoff import NativeTlsHandoff
c=NativeTlsHandoff(descriptor=3,peer_pid=p['native_pid'],peer_uid=p['native_uid'],creator_pid=p['creator_pid'],creator_uid=p['creator_uid'],grant_ref=p['grant_ref'],info_digest=p['info_digest'],authorize=lambda:True)
value=c.read_owned(128)
assert value==b'synthetic-supervised-input'
value[:]=b'\0'*len(value)
ack=bytearray(b'ack');assert c.write_owned(ack)==3 and not any(ack)
c.close()
`
			launch := NativeWorkerLaunch{Executable: python, ExecutableSHA256: sha256.Sum256(image), Args: []string{"-I", "-B", "-S", "-c", code, root, mode}, Directory: "/", Timeout: 4 * time.Second}
			if mode == "launch-timeout" || mode == "started-timeout" || mode == "worker-timeout" || mode == "handoff-timeout" {
				launch.Timeout = 350 * time.Millisecond
			}
			if mode == "wrong-image" {
				launch.ExecutableSHA256[0] ^= 0xff
			}
			if mode == "wrong-info" {
				scope.InfoDigest[0] ^= 0xff
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = client.Write([]byte("synthetic-supervised-input"))
				var ack [3]byte
				_, _ = io.ReadFull(client, ack[:])
			}()
			before := time.Now()
			err := SuperviseNativeHandoffWorker(context.Background(), session, scope, launch, a)
			if mode == "ok" || mode == "mutated-arguments" {
				if err != nil {
					t.Fatal("supervised fixture failed", err)
				}
			} else if err != ErrDenied {
				t.Fatal("unsanitized or successful denied worker", err)
			}
			if elapsed := time.Since(before); elapsed > 5*time.Second {
				t.Fatal("worker exceeded acceptance bound")
			}
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("TLS peer not retired")
			}
			if pid := a.pid.Load(); pid > 0 && unix.Kill(int(pid), 0) != unix.ESRCH {
				t.Fatal("child not reaped")
			}
			if (mode == "wrong-image" || mode == "wrong-info") && (a.launches.Load() != 0 || a.started.Load() != 0) {
				t.Fatal("authority contacted before local profile rejection")
			}
			if (mode == "launch-denied" || mode == "launch-panic" || mode == "launch-timeout") && a.started.Load() != 0 {
				t.Fatal("denied launch started a worker")
			}
		})
	}
}
