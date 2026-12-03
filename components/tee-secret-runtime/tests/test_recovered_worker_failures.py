"""Recovery admission denials; native test fixture, never production authority."""
import hashlib,socket,struct,subprocess,sys
from pathlib import Path
def main():
    raise SystemExit('I_Mortal_PREBUILD_SECURITY_DENIED')
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    binary=Path(sys.argv[1]);assert binary.resolve()==binary and str(binary).startswith('/var/tmp/imortal-native-worker-')
    for mode in range(1,9):
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        parent.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);parent.settimeout(5)
        process=subprocess.Popen([str(binary),str(child.fileno()),str(mode)],pass_fds=(child.fileno(),),
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        child.close()
        try:
            assert parent.recv(256)==b'',('RECOVERY_ADMISSION_RETURNED_SUCCESS',mode)
            stdout,stderr=process.communicate(timeout=5)
            assert process.returncode==2 and stdout is None and stderr is None,('RECOVERY_FAILURE_OUTPUT',mode)
        finally:
            parent.close()
            if process.poll() is None:process.kill();process.communicate(timeout=5)
    print('eight recovery snapshot/pin/currentness failures denied without replacement identity')
    for mode in (9,10):
        parent,child=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        parent.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1);parent.settimeout(5)
        process=subprocess.Popen([str(binary),str(child.fileno()),str(mode)],pass_fds=(child.fileno(),),
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C'},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        child.close();header=struct.Struct('>8sBBBBI');magic=b'IMNED002'
        try:
            manifest=parent.recv(256);assert len(manifest)==128
            hello=parent.recv(256);assert len(hello)==80 and hello[48:80]==manifest[64:96]
            message=b'preexisting-native-reference-restoration-test'
            body=b'\xaa'*32+b'\xbb'*32+b'\xcc'*32+b'\xdd'*32+struct.pack('>IB3x',1,1)+b'\x11'*32
            body+=manifest[:32]+manifest[96:128]+hashlib.sha256(message).digest()+struct.pack('>I',len(message))+message
            parent.send(header.pack(magic,2,0,0,0,len(body))+body);reply=parent.recv(256)
            assert reply[:16]==header.pack(magic,2,0,0,0,64) and len(reply)==80
            Ed25519PublicKey.from_public_bytes(manifest[32:64]).verify(reply[16:],message)
            tampered=bytearray(body);tampered[200]^=1
            parent.send(header.pack(magic,2,0,0,0,len(body))+tampered)
            assert parent.recv(256)==header.pack(magic,2,1,0,0,0)
            parent.send(header.pack(magic,3,0,0,0,0));assert parent.recv(256)==header.pack(magic,3,0,0,0,0)
            stdout,stderr=process.communicate(timeout=5);assert process.returncode==0 and stdout is None and stderr is None
        finally:
            parent.close()
            if process.poll() is None:process.kill();process.communicate(timeout=5)
        print('restored receipt pin and wallet registry sign/deny checks passed; same-process fixture only')

if __name__ == "__main__":
    main()
