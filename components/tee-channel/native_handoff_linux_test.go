//go:build linux && !android

package teechannel

// Actual Python subprocess credentials and software TLS; no production grant/TPM.
import (
	"context"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type handoffAuthorityFixture struct {
	denyRead bool
	reads    atomic.Int32
}

func (a *handoffAuthorityFixture) AuthorizeHandoff(_ context.Context, _ ServerChannelInfo, _ NativeHandoffPeer, _ NativeHandoffScope, _ uint32, command byte) error {
	if command == 2 && a.reads.Add(1) >= 2 && a.denyRead {
		return ErrDenied
	}
	return nil
}

func TestNativeHandoffPythonCredentialsAndPrivateIO(t *testing.T) {
	for _, mode := range []string{"ok", "wrong-actor", "wrong-creator", "wrong-grant", "deny-after-read", "rights", "oversize", "wrong-sequence", "public-protocol"} {
		t.Run(mode, func(t *testing.T) {
			session, client, _, _, _, _ := serverSessionFixture(t)
			info, err := session.Info()
			if err != nil {
				t.Fatal(err)
			}
			digest, err := NativeHandoffInfoDigest(info)
			if err != nil {
				t.Fatal(err)
			}
			scope := NativeHandoffScope{InfoDigest: digest}
			for i := range scope.Grant {
				scope.Grant[i] = 0x33
			}
			pair := registrySocketPair(t)
			parent := os.NewFile(uintptr(pair[1]), "python-handoff-child")
			root, err := filepath.Abs("../tee-wallet-custody")
			if err != nil {
				t.Fatal(err)
			}
			code := `import os,sys,socket,struct,array
sys.path.insert(0,sys.argv[1])
from imortal_custody.native_tls_handoff import NativeTlsHandoff,HEADER
from imortal_custody.common import CustodyDenied
mode=sys.argv[4]
if mode in ('oversize','wrong-sequence','public-protocol'):
 s=socket.socket(fileno=3);body=b'x'*65537 if mode=='oversize' else b''
 packet=HEADER.pack(b'IMREG001' if mode=='public-protocol' else b'IMTLS001',1,1,0,0,2 if mode=='wrong-sequence' else 1,len(body),bytes.fromhex(sys.argv[2]))+body
 s.send(packet);assert not s.recv(1024);s.close();print('denied');raise SystemExit(0)
if mode=='rights':
 s=socket.socket(fileno=3); fd=os.open('/dev/null',os.O_RDONLY)
 s.sendmsg([HEADER.pack(b'IMTLS001',1,1,0,0,1,0,bytes.fromhex(sys.argv[2]))],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array('i',[fd]))]);os.close(fd)
 assert not s.recv(1024);s.close();print('denied');raise SystemExit(0)
try:
 grant='44'*32 if mode=='wrong-grant' else sys.argv[2]
 channel=NativeTlsHandoff(descriptor=3,peer_pid=os.getppid(),peer_uid=os.geteuid(),creator_pid=os.getppid(),creator_uid=os.geteuid(),grant_ref=grant,info_digest=sys.argv[3],authorize=lambda:True)
 metadata=channel.channel_info()
 assert metadata['info_digest']==sys.argv[3] and metadata['session_digest']==sys.argv[5]
 assert metadata['peer_digest']==sys.argv[6] and metadata['spki_digest']==sys.argv[7]
 value=channel.read_owned(128)
 assert value==b'synthetic-native-secret';value[:]=b'\0'*len(value)
 ack=bytearray(b'ack');assert channel.write_owned(ack)==3 and not any(ack)
 channel.close();assert mode=='ok';print('ok')
except CustodyDenied:
 assert mode!='ok';print('denied')
`
			cmd := exec.Command("/usr/bin/python3", "-I", "-B", "-S", "-c", code, root, hex.EncodeToString(scope.Grant[:]), hex.EncodeToString(digest[:]), mode, hex.EncodeToString(info.Session[:]), hex.EncodeToString(info.Peer[:]), hex.EncodeToString(info.Binding.SPKI[:]))
			cmd.ExtraFiles = []*os.File{parent}
			var output strings.Builder
			cmd.Stdout = &output
			cmd.Stderr = &output
			if err = cmd.Start(); err != nil {
				parent.Close()
				t.Fatal(err)
			}
			parent.Close()
			peer := NativeHandoffPeer{ActorPID: int32(cmd.Process.Pid), ActorUID: uint32(os.Geteuid()), CreatorPID: int32(os.Getpid()), CreatorUID: uint32(os.Geteuid())}
			if mode == "wrong-actor" {
				peer.ActorPID++
			}
			if mode == "wrong-creator" {
				peer.CreatorPID++
			}
			done := make(chan struct{})
			go func() {
				_, _ = client.Write([]byte("synthetic-native-secret"))
				if mode == "ok" {
					buf := make([]byte, 3)
					_, _ = io.ReadFull(client, buf)
				}
				close(done)
			}()
			err = ServeNativeHandoff(context.Background(), pair[0], peer, scope, session, &handoffAuthorityFixture{denyRead: mode == "deny-after-read"})
			if mode == "ok" && err != nil || mode != "ok" && err != ErrDenied {
				t.Fatal("handoff outcome mismatch", err)
			}
			if e := cmd.Wait(); e != nil {
				t.Fatal("Python handoff failed", e, output.String())
			}
			<-done
			want := "denied"
			if mode == "ok" {
				want = "ok"
			}
			if strings.TrimSpace(output.String()) != want {
				t.Fatal("unexpected private handoff output")
			}
		})
	}
}
