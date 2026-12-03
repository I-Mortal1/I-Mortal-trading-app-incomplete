"""TEST ONLY socket bridge; no listener, production auth or signer capability."""
import hashlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from provider_authority import Request,WIRE,AdmissionDenied
from provider_pairs import AnchoredProviderPairs,pair_stream
from imortal_custody.journal import AuthorizationJournal,GENESIS
from imortal_custody.checkpoint import CheckpointStore

def run(native,fixture):
    data=Path(fixture).read_bytes();assert data[:8]==b'IMPAFX01';at=8;keys=[]
    for _ in range(2):
        size=int.from_bytes(data[at:at+2],'big');at+=2;keys.append(data[at:at+size]);at+=size
    pair=tuple(Request(*WIRE.unpack(data[at+188*i:at+188*(i+1)])[1:]) for i in range(2))
    assert all(q.fingerprint==hashlib.sha256(key).digest() for q,key in zip(pair,keys))
    profiles=tuple((q.version,q.fingerprint) for q in pair);realm=b'r'*32;peer=b'p'*32;stream=pair_stream(realm,profiles)
    with tempfile.TemporaryDirectory(prefix='imortal-native-pair-') as directory:
        path=Path(directory);anchor=CheckpointStore(path/'checkpoint',create=True,development_mode=True);anchor.enroll(stream,{'sequence':0,'head':GENESIS})
        journal=AuthorizationJournal(path/'journal',stream=stream,anchor=anchor,bootstrap=True)
        ledger=AnchoredProviderPairs(journal,realm,profiles,4,lambda *args:True,lambda:1001);assert ledger.issue(pair,peer,1015)
        server,client=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        for endpoint in (server,client):
            endpoint.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
            endpoint.setsockopt(socket.SOL_SOCKET,socket.SO_RCVTIMEO,struct.pack('ll',3,0));endpoint.setsockopt(socket.SOL_SOCKET,socket.SO_SNDTIMEO,struct.pack('ll',3,0))
        process=None
        try:
            process=subprocess.Popen([native,fixture,str(client.fileno())],pass_fds=(client.fileno(),),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);client.close();results=[]
            for _ in range(2):
                packet,ancillary,flags,_=server.recvmsg(297,socket.CMSG_SPACE(12),socket.MSG_CMSG_CLOEXEC)
                assert not flags&(socket.MSG_TRUNC|socket.MSG_CTRUNC) and len(packet)==296 and packet[:8]==b'IMPAC001'
                assert len(ancillary)==1;level,kind,credentials=ancillary[0];assert level==socket.SOL_SOCKET and kind==socket.SCM_CREDENTIALS
                pid,uid,gid=struct.unpack('3i',credentials);assert pid==process.pid and uid==os.geteuid()
                requests=[]
                for i in range(2):
                    value=packet[16+140*i:16+140*(i+1)];role=int.from_bytes(value[:4],'big');version,fp=profiles[i]
                    requests.append(Request(role,version,fp,*(value[j:j+32] for j in (4,36,68,100)),int.from_bytes(value[132:140],'big')))
                try:accepted=ledger.consume(tuple(requests),peer,int.from_bytes(packet[8:16],'big'))
                except AdmissionDenied:accepted=False
                results.append(accepted);assert server.send(bytes([accepted]))==1
            stdout,stderr=process.communicate(timeout=5);assert process.returncode==0 and not stderr and results==[True,False]
            assert journal._current()[0]==2;print(stdout.strip());print('native callback -> paired ledger: one durable spend, replay denied')
        finally:
            if process is not None and process.poll() is None:process.kill();process.communicate(timeout=5)
            server.close();client.close();journal.close();anchor.close()

if __name__=='__main__':run(sys.argv[1],sys.argv[2])
