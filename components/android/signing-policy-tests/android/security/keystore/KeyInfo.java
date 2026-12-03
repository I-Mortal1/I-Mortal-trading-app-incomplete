package android.security.keystore;
import java.security.spec.KeySpec;
/** Controllable metadata fixture; not hardware provenance or Android code. */
public final class KeyInfo implements KeySpec {
    public int securityLevel=2, keySize=256, origin=1, purposes=4, duration=0, authType=2;
    public String[] digests={"SHA-256"};
    public boolean authentication=true, invalidated=true;
    public int getSecurityLevel(){return securityLevel;}
    public int getKeySize(){return keySize;}
    public int getOrigin(){return origin;}
    public int getPurposes(){return purposes;}
    public String[] getDigests(){return digests;}
    public boolean isUserAuthenticationRequired(){return authentication;}
    public int getUserAuthenticationValidityDurationSeconds(){return duration;}
    public int getUserAuthenticationType(){return authType;}
    public boolean isInvalidatedByBiometricEnrollment(){return invalidated;}
}
