// I_Mortal public POSIX metadata predicate only, NOT native/store admission.
// A private leaf cannot prevent substitution through a writable ancestor.
export function requirePrivatePosixAncestor(mode,owner,currentUid){
 const fail=()=>{throw Error('PRIVATE_STORE_ANCESTOR_REQUIRED');};
 if(!Number.isSafeInteger(mode)||mode<0||mode>0xffff||
    !Number.isSafeInteger(owner)||owner<0||owner>0xffffffff||
    !Number.isSafeInteger(currentUid)||currentUid<0||currentUid>0xffffffff)fail();
 if((mode&0o170000)!==0o040000||owner!==0&&owner!==currentUid||
    (mode&0o022)!==0&&!(owner===0&&(mode&0o1000)!==0))fail();
}
