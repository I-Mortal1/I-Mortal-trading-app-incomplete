"""Reject output-capable startup stdio before fixture key initialization."""
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    binary=Path(sys.argv[1]).resolve(strict=True)
    for kind in ('pipe','regular-file','wrong-null-access'):
        for stream in ('stdin','stdout','stderr'):
            parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            parent.settimeout(2)
            with tempfile.TemporaryFile() as regular:
                wrong=os.open('/dev/null',os.O_WRONLY if stream=='stdin' else os.O_RDONLY)
                try:
                    streams=dict(stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                    streams[stream]=subprocess.PIPE if kind=='pipe' else regular if kind=='regular-file' else wrong
                    process=subprocess.Popen([str(binary),str(child.fileno())],
                        pass_fds=(child.fileno(),),env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},**streams)
                    child.close()
                    try:
                        stdout,stderr=process.communicate(timeout=5)
                        assert process.returncode==2, 'UNSAFE_STDIO_NOT_DENIED'
                        assert stdout in (None,b'') and stderr in (None,b''), 'UNEXPECTED_STDIO_OUTPUT'
                        try:received=parent.recv(256)
                        except ConnectionResetError:received=b''
                        assert received==b'', 'UNEXPECTED_BOOTSTRAP_OUTPUT'
                        regular.seek(0);assert regular.read()==b'', 'UNEXPECTED_FILE_OUTPUT'
                    finally:
                        if process.poll() is None:process.kill();process.wait(timeout=2)
                finally:
                    os.close(wrong);parent.close();child.close()
            print(kind+'-'+stream+'-denied-before-bootstrap')

if __name__ == "__main__":
    main()
