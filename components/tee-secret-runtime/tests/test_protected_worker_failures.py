"""Disposable native fixture failures. No credentials or private-key IPC."""
import os,socket,struct,subprocess,sys
from pathlib import Path
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    binary=Path(sys.argv[1])
    assert binary.resolve()==binary and str(binary).startswith('/var/tmp/imortal-native-worker-')
    header=struct.Struct('>8sBBBBI');magic=b'IMNED002'
    for mode in range(1,13):
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        parent.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);parent.settimeout(5)
        process=subprocess.Popen([str(binary),str(child.fileno()),str(mode)],pass_fds=(child.fileno(),),
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        child.close()
        try:
            hello=parent.recv(256)
            if mode in (1,2,3,7,9):
                assert hello==b'',('UNEXPECTED_BOOTSTRAP_SUCCESS',mode)
            else:
                assert len(hello)==80 and hello[:16]==header.pack(magic,0,0,0,0,64)
                body=b'\xaa'*32+b'\xbb'*32+b'\xcc'*32+b'\xdd'*32+struct.pack('>IB3x',1,1)+b'\x11'*32+b'\x22'*32
                assert len(body)==200
                parent.send(header.pack(magic,1,0,0,0,200)+body)
                assert parent.recv(256)==header.pack(magic,1,1,0,0,0),('UNEXPECTED_ENROLLMENT_SUCCESS',mode)
                assert parent.recv(256)==b'',('LIFECYCLE_FAILURE_NOT_TERMINAL',mode)
            stdout,stderr=process.communicate(timeout=5)
            assert process.returncode==2 and stdout is None and stderr is None,('NONEMPTY_FAILURE_OUTPUT',mode)
        finally:
            parent.close()
            if process.poll() is None:process.kill();process.communicate(timeout=5)
    print('twelve protected-worker startup/enrollment/registry failure cases passed; no ephemeral fallback')

if __name__ == "__main__":
    main()
