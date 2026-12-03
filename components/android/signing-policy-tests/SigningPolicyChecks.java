import java.security.*;
import java.security.cert.Certificate;
import java.security.spec.*;
import java.util.*;
import java.io.*;
import android.security.keystore.KeyInfo;
import com.imortal.auth.RegistrationDeviceKey;
import com.imortal.auth.TransactionApprovalKey;

/** Exercises actual Kotlin proof methods with synthetic JCA services only. */
public final class SigningPolicyChecks {
    static KeyInfo metadata;
    static boolean missing;
    static String algorithm;
    static int initCalls, exportCalls, checks, loadCalls;
    public static final class Handle implements PrivateKey {
        public String getAlgorithm(){return algorithm;}
        public String getFormat(){throw new AssertionError("Private-key format requested");}
        public byte[] getEncoded(){exportCalls++;throw new AssertionError("Private-key export attempted");}
    }
    public static final class Store extends KeyStoreSpi {
        public Key engineGetKey(String a,char[] p){return missing?null:new Handle();}
        public Certificate[] engineGetCertificateChain(String a){return null;}
        public Certificate engineGetCertificate(String a){return null;}
        public Date engineGetCreationDate(String a){return null;}
        public void engineSetKeyEntry(String a,Key k,char[] p,Certificate[] c){throw new AssertionError();}
        public void engineSetKeyEntry(String a,byte[] k,Certificate[] c){throw new AssertionError();}
        public void engineSetCertificateEntry(String a,Certificate c){throw new AssertionError();}
        public void engineDeleteEntry(String a){throw new AssertionError();}
        public Enumeration<String> engineAliases(){return Collections.emptyEnumeration();}
        public boolean engineContainsAlias(String a){return true;}
        public int engineSize(){return 1;}
        public boolean engineIsKeyEntry(String a){return true;}
        public boolean engineIsCertificateEntry(String a){return false;}
        public String engineGetCertificateAlias(Certificate c){return null;}
        public void engineStore(OutputStream s,char[] p){throw new AssertionError();}
        public void engineLoad(InputStream s,char[] p){loadCalls++;}
    }
    public static final class Factory extends KeyFactorySpi {
        protected PublicKey engineGeneratePublic(KeySpec s){throw new AssertionError();}
        protected PrivateKey engineGeneratePrivate(KeySpec s){throw new AssertionError();}
        protected <T extends KeySpec> T engineGetKeySpec(Key k,Class<T> c){return c.cast(metadata);}
        protected Key engineTranslateKey(Key k){throw new AssertionError();}
    }
    public static final class Signer extends SignatureSpi {
        protected void engineInitVerify(PublicKey k){throw new AssertionError();}
        protected void engineInitSign(PrivateKey k){if(!(k instanceof Handle))throw new AssertionError();initCalls++;}
        protected void engineUpdate(byte b){throw new AssertionError();}
        protected void engineUpdate(byte[] b,int a,int n){throw new AssertionError();}
        protected byte[] engineSign(){throw new AssertionError("No signing in policy tests");}
        protected boolean engineVerify(byte[] b){throw new AssertionError();}
        @Deprecated protected void engineSetParameter(String a,Object b){throw new AssertionError();}
        @Deprecated protected Object engineGetParameter(String a){throw new AssertionError();}
    }
    public static final class FixtureProvider extends Provider {
        public FixtureProvider(){
            super("AndroidKeyStore","1.0","Synthetic JVM fixture only");
            put("KeyStore.AndroidKeyStore",Store.class.getName());
            put("KeyFactory.EC",Factory.class.getName());
            put("Signature.SHA256withECDSA",Signer.class.getName());
        }
    }
    static void reset(){metadata=new KeyInfo();missing=false;algorithm="EC";initCalls=0;exportCalls=0;android.os.Build.VERSION.SDK_INT=35;}
    static void check(Runnable call,boolean allowed){
        boolean denied=false;
        try{call.run();}catch(IllegalStateException e){denied=true;}
        if(denied==allowed || initCalls!=(allowed?1:0) || exportCalls!=0)throw new AssertionError("Proof policy bypass: allowed="+allowed+", denied="+denied+", initializations="+initCalls+", exports="+exportCalls);
        checks++;
    }
    static void exercise(Runnable call){
        reset();check(call,true);
        List<Runnable> bad=List.of(
            ()->metadata.securityLevel=0, ()->metadata.securityLevel=1,
            ()->metadata.keySize=384, ()->metadata.origin=2, ()->metadata.purposes=12,
            ()->metadata.digests=new String[]{"SHA-256","SHA-512"},
            ()->metadata.authentication=false, ()->metadata.duration=30,
            ()->metadata.authType=1, ()->metadata.invalidated=false,
            ()->missing=true, ()->algorithm="RSA", ()->android.os.Build.VERSION.SDK_INT=30);
        for(Runnable change:bad){reset();change.run();check(call,false);}
    }
    public static void main(String[] args){
        Security.insertProviderAt(new FixtureProvider(),1);
        boolean emptyDenied=false;
        try{new RegistrationDeviceKey(new UUID(0,0),null);}catch(IllegalArgumentException e){emptyDenied=true;}
        if(!emptyDenied || loadCalls!=0)throw new AssertionError("Invalid registration reached the keystore");
        checks++;
        emptyDenied=false;
        try{new TransactionApprovalKey(new UUID(0,0),null);}catch(IllegalArgumentException e){emptyDenied=true;}
        if(!emptyDenied || loadCalls!=0)throw new AssertionError("Invalid approval reached the keystore");
        checks++;
        RegistrationDeviceKey registration=new RegistrationDeviceKey(UUID.randomUUID(),null);
        TransactionApprovalKey approval=new TransactionApprovalKey(UUID.randomUUID(),null);
        exercise(()->registration.preparePossessionProof());
        exercise(()->approval.preparePossessionProof());
        // Internal Kotlin method is name-mangled; find its single runtime entry.
        var methods=Arrays.stream(RegistrationDeviceKey.class.getDeclaredMethods())
            .filter(m->m.getName().startsWith("prepareRecipientProof$")).toList();
        if(methods.size()!=1)throw new AssertionError("Recipient entry changed");
        exercise(()->{try{methods.get(0).invoke(registration);}catch(java.lang.reflect.InvocationTargetException e){
            if(e.getCause() instanceof IllegalStateException x)throw x;
            throw new AssertionError(e.getCause());
        }catch(ReflectiveOperationException e){throw new AssertionError(e);}});
        reset();android.os.Build.VERSION.SDK_INT=30;check(()->registration.createForAuthorizedRegistration(new byte[32]),false);
        reset();android.os.Build.VERSION.SDK_INT=30;check(()->approval.createForAuthorizedEnrollment(new byte[32]),false);
        System.out.println("{\"scope\":\"synthetic-jca-signing-policy-only\",\"checks_passed\":"+checks+
            ",\"private_key_encoding_requested\":false,\"hardware_tested\":false,\"signing_performed\":false,\"production_ready\":false}");
    }
}
