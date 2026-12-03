"""Private synthetic worker receive boundaries; no secret values or public traffic."""
import array
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys

def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    binary=Path(sys.argv[1]).resolve(strict=True)
    for mode in ('clean-eof','empty-packet','empty-rights','truncated-rights','oversize-packet','receive-timeout'):
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        parent.settimeout(2)
        process=subprocess.Popen([str(binary),str(child.fileno())],pass_fds=(child.fileno(),),
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        child.close()
        try:
            hello=parent.recv(256);assert len(hello)==80 and hello[:8]==b'IMNED002'
            if mode=='clean-eof':parent.shutdown(socket.SHUT_WR)
            elif mode=='empty-packet':parent.send(b'')
            elif mode in ('empty-rights','truncated-rights'):
                marker=os.open('/dev/null',os.O_RDONLY|os.O_CLOEXEC)
                try:
                    descriptors=array.array('i',[marker]*(1 if mode=='empty-rights' else 100))
                    frame=b'' if mode=='empty-rights' else struct.pack('>8sBBBBI',b'IMNED002',3,0,0,0,0)
                    parent.sendmsg([frame],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,descriptors)])
                finally:os.close(marker)
            elif mode=='oversize-packet':parent.send(b'P'*8481)
            process.wait(timeout=8)
            assert process.returncode==(0 if mode=='clean-eof' else 2), 'RECEIVE_FAILURE_NOT_TERMINAL'
            try:received=parent.recv(256)
            except ConnectionResetError:received=b''
            assert received==b'', 'INVALID_PACKET_RETURNED_SUCCESS_OR_OUTPUT'
        finally:
            parent.close();child.close()
            if process.poll() is None:process.kill();process.wait(timeout=2)
        print(mode+'-boundary-passed')

if __name__ == "__main__":
    main()
