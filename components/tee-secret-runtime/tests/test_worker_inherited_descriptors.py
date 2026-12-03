"""Negative startup capability checks; only public disposable descriptors."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    binary=Path(sys.argv[1]).resolve(strict=True)
    for kind in ('file','pipe','socket','duplicate-channel','eventfd'):
        with tempfile.TemporaryDirectory(prefix='public-fd-fixture-') as temporary:
            parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            parent.settimeout(2)
            extra_socket=None;other=None
            if kind=='file':
                path=Path(temporary)/'public-marker';path.write_bytes(b'public synthetic fixture, not a credential')
                extra=os.open(path,os.O_RDONLY)
            elif kind=='pipe':extra,other=os.pipe()
            elif kind=='socket':
                extra_socket=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
                extra=extra_socket.fileno()  # No connect, bind, listen or public traffic.
            elif kind=='duplicate-channel':extra=os.dup(child.fileno())
            else:extra=os.eventfd(0,os.EFD_CLOEXEC)
            try:
                process=subprocess.Popen([str(binary),str(child.fileno())],
                    pass_fds=(child.fileno(),extra),env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},
                    stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                child.close()
                # Only the child should retain this deliberately unexpected handle.
                # In particular, our duplicate-channel copy would suppress EOF.
                if extra_socket is not None:extra_socket.close();extra_socket=None
                else:os.close(extra)
                extra=None
                try:
                    stdout,stderr=process.communicate(timeout=5)
                    assert process.returncode==2 and stdout is None and stderr is None, 'WORKER_DID_NOT_DENY_QUIETLY'
                    try:received=parent.recv(256)
                    except ConnectionResetError:received=b''
                    assert received==b'', 'UNEXPECTED_BOOTSTRAP_OUTPUT'
                finally:
                    if process.poll() is None:process.kill();process.wait(timeout=2)
            finally:
                parent.close();child.close()
                if extra_socket is not None:extra_socket.close()
                elif extra is not None:os.close(extra)
                if other is not None:os.close(other)
        print('unexpected-inherited-'+kind+'-denied-before-bootstrap')

if __name__ == "__main__":
    main()
