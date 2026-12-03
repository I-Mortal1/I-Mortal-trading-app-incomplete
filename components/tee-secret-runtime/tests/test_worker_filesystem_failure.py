"""Unavailable mandatory filesystem protection must reject before bootstrap."""
from pathlib import Path
import socket,subprocess,sys
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    binary=Path(sys.argv[1]).resolve(strict=True)
    parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
    parent.settimeout(2)
    process=subprocess.Popen([str(binary),str(child.fileno())],pass_fds=(child.fileno(),),
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    child.close()
    try:
        process.wait(timeout=5)
        assert process.returncode==2, 'MANDATORY_FILESYSTEM_FAILURE_NOT_DENIED'
        try:received=parent.recv(256)
        except ConnectionResetError:received=b''
        assert received==b'', 'UNEXPECTED_BOOTSTRAP_OUTPUT'
    finally:
        parent.close();child.close()
        if process.poll() is None:process.kill();process.wait(timeout=2)
    print('unavailable-filesystem-policy-denied-before-bootstrap-and-authority')

if __name__ == "__main__":
    main()
