package com.imortal.auth

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.system.Os
import android.system.OsConstants
import android.system.ErrnoException
import androidx.biometric.BiometricPrompt
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher

/** Native-only encrypted store. No plaintext token getter or WebView bridge.
 * Durable local state is not independent anti-rollback evidence: every real
 * account use still requires current protected server validation/revocation. */
class DurableNativeSessionStore private constructor(private val directory: File,
    private val profile: NativeSessionStoreProfile) {
    private val file=File(directory,"session.sqlite3")
    private val poisoned=AtomicBoolean(false)
    private val transactions=NativeStoreTransactionGuard()
    internal data class Snapshot(val generation: Long,val stage: String,val request: String,
        val envelope: String,val ciphertext: ByteArray,val ciphertextDigest: String) {
        override fun toString()="NativeSessionSnapshot [redacted]"
    }
    private fun checkDirectoryMetadata() {
        val dir=Os.lstat(directory.path)
        check(OsConstants.S_ISDIR(dir.st_mode) && dir.st_uid==android.os.Process.myUid() && dir.st_mode and 63==0)
    }
    private fun requireNoEnrollmentSidecars() {
        checkDirectoryMetadata()
        for(suffix in listOf("-journal","-wal","-shm")) {
            try { Os.lstat(file.path+suffix) } catch(failure: ErrnoException) {
                if(failure.errno==OsConstants.ENOENT) { checkDirectoryMetadata();continue } else throw failure
            }
            error("Existing enrollment sidecar; do not replace or retry")
        }
    }
    private fun checkPath() {
        check(!poisoned.get());profile.check();checkDirectoryMetadata()
        val info=Os.lstat(file.path)
        check(OsConstants.S_ISREG(info.st_mode) && info.st_uid==android.os.Process.myUid() && info.st_nlink==1L && info.st_mode and 63==0)
        for(suffix in listOf("-journal","-wal","-shm")) {
            val side=File(file.path+suffix)
            // exists() follows symlinks and misses dangling links. Only an
            // explicit ENOENT from lstat means an optional sidecar is absent.
            val stat=try { Os.lstat(side.path) } catch (failure: ErrnoException) {
                if(failure.errno==OsConstants.ENOENT) { checkDirectoryMetadata();continue } else throw failure
            }
            check(OsConstants.S_ISREG(stat.st_mode) && stat.st_uid==android.os.Process.myUid() && stat.st_nlink==1L && stat.st_mode and 63==0)
        }
    }
    private fun <T> transaction(block: (SQLiteDatabase) -> T): T = transactions.runClosedResource(
        open = {
            checkPath()
            SQLiteDatabase.openDatabase(file.path,null,SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.NO_LOCALIZED_COLLATORS)
        },
        operation = { db ->
            NativeSqliteConnectionPolicy.apply(db)
            db.beginTransaction()
            try {
                NativeSqliteSchemaPolicy.verify(db)
                val generation=meta(db);check(generation>0)
                val value=block(db);NativeSqliteSchemaPolicy.verify(db);NativeSqliteConnectionPolicy.verifyStoreVersion(db);profile.check();checkPath();db.setTransactionSuccessful();value
            } finally { db.endTransaction() }
        },
        afterClose = { syncDirectory(directory);checkPath() }
    )
    private fun meta(db: SQLiteDatabase): Long {
        NativeSqliteConnectionPolicy.verifyStoreVersion(db)
        db.rawQuery("SELECT base_generation FROM replacement WHERE id=1",null).close()
        return db.rawQuery(NativeSqliteRecordQueries.metadata,null).use {
        check(it.moveToFirst() && it.getString(0)==profile.digest)
        val generation=it.getLong(1);check(!it.moveToNext() && generation in 1 until Long.MAX_VALUE);generation
        }
    }
    private fun read(db: SQLiteDatabase): Snapshot? = db.rawQuery(NativeSqliteRecordQueries.credential,null).use {
        if(!it.moveToFirst())null else {
            val stage=it.getString(0);val request=it.getString(1);val envelope=it.getString(2);val cipher=it.getBlob(3);val hash=it.getString(4)
            check(stage in setOf("pending","ack-preparing","ack-prepared","activating","active") &&
                NativeSessionStoreProfile.valid(request) && NativeSessionStoreProfile.valid(envelope) && cipher.size in 37..16420 && NativeSessionEnvelope.digest(cipher)==hash)
            if(stage=="active") {
                check(!it.isNull(5) && !it.isNull(6) && !it.isNull(7))
                NativeSessionActivation.verifyStored(profile,request,envelope,it.getBlob(5),it.getBlob(6),it.getString(7),System.currentTimeMillis()/1000)
            } else check(it.isNull(5) && it.isNull(6) && it.isNull(7))
            val result=Snapshot(meta(db),stage,request,envelope,cipher,hash);check(!it.moveToNext());result
        }
    }
    private fun same(db: SQLiteDatabase,expected: Snapshot): Snapshot {
        val current=read(db) ?: error("Stored session changed")
        check(current.generation==expected.generation && current.stage==expected.stage && current.request==expected.request &&
            current.envelope==expected.envelope && current.ciphertextDigest==expected.ciphertextDigest)
        return current
    }
    private fun transition(db: SQLiteDatabase,expected: Snapshot,stage: String): Snapshot {
        same(db,expected);db.execSQL("UPDATE credential SET stage=? WHERE id=1",arrayOf(stage))
        db.execSQL("UPDATE metadata SET generation=generation+1 WHERE id=1")
        return read(db) ?: error("Missing state")
    }
    fun stagePending(record: NativeSessionRecipient.PendingRecord) {
        val cipher=record.encryptedBytes()
        try {
            require(record.enrollmentId==profile.enrollmentId && record.accountRef==profile.accountRef &&
                record.deviceRef==profile.deviceRef && cipher.size in 37..16420 && NativeSessionStoreProfile.valid(record.requestDigest) && NativeSessionStoreProfile.valid(record.envelopeDigest))
            transaction { db ->
                check(read(db)==null)
                db.execSQL("INSERT INTO credential(id,stage,request,envelope,ciphertext,ciphertext_digest) VALUES(1,'pending',?,?,?,?)",
                    arrayOf(record.requestDigest,record.envelopeDigest,cipher,NativeSessionEnvelope.digest(cipher)))
                db.execSQL("UPDATE metadata SET generation=generation+1 WHERE id=1")
            }
        } catch (_: Exception) { error("Native pending storage denied or uncertain") }
        finally { cipher.fill(0) }
    }
    /** Stage labels are diagnostics only, not authentication/transaction grants. */
    fun inspectStage(): String = try { transaction { read(it)?.stage ?: "empty" } } catch (_: Exception) { error("Native store unavailable") }
    class DeliveryReceipt internal constructor(val requestDigest: String,val envelopeDigest: String,val acknowledgement: String) {
        override fun toString()="NativeDeliveryReceipt [redacted]"
    }
    fun prepareAcknowledgement(storage: SessionProtection): AcknowledgementOperation {
        require(storage.enrollmentId==profile.enrollmentId)
        val snapshot=transaction { db ->
            val pending=read(db) ?: error("Pending delivery required");check(pending.stage=="pending")
            transition(db,pending,"ack-preparing")
        }
        // Reserve the one-use attempt durably before invoking protected hardware.
        // Failure leaves ack-preparing uncertain; never reset/retry automatically.
        return AcknowledgementOperation(snapshot,storage.prepareUnprotect(snapshot.ciphertext))
    }
    inner class AcknowledgementOperation internal constructor(private val snapshot: Snapshot,
        private val protection: SessionProtection.Operation,private val replacement: Boolean=false) : AutoCloseable {
        private val used=AtomicBoolean(false)
        private val closed=AtomicBoolean(false)
        private val born=android.os.SystemClock.elapsedRealtime()
        private fun sameAck(db: SQLiteDatabase)=if(replacement)sameReplacement(db,snapshot) else same(db,snapshot)
        private fun checkCurrent() {
            check(!closed.get() && !used.get() && android.os.SystemClock.elapsedRealtime()-born in 0..59999)
            transaction { sameAck(it) }
        }
        fun cryptoObject(): BiometricPrompt.CryptoObject = try { checkCurrent();protection.cryptoObject() }
            catch (_: Exception) { close();error("Native acknowledgement unavailable") }
        fun complete(authenticatedCipher: Cipher): DeliveryReceipt {
            check(used.compareAndSet(false,true))
            var plaintext: ByteArray?=null
            try {
                check(!closed.get() && android.os.SystemClock.elapsedRealtime()-born in 0..59999);transaction { sameAck(it) }
                plaintext=protection.complete(authenticatedCipher)
                check(!closed.get());val mac=NativePendingRecordEnvelope.acknowledge(plaintext,snapshot.request,snapshot.envelope)
                var attempted=false
                try {
                    val prepared=transaction { db ->
                        check(!closed.get() && android.os.SystemClock.elapsedRealtime()-born in 0..59999);attempted=true
                        if(replacement)transitionReplacement(db,snapshot,"ack-prepared") else transition(db,snapshot,"ack-prepared")
                    }
                    transaction { if(replacement)sameReplacement(it,prepared) else same(it,prepared) }
                    check(!closed.get() && android.os.SystemClock.elapsedRealtime()-born in 0..59999)
                } catch(e: Exception) { if(attempted)poisoned.set(true);throw e }
                return DeliveryReceipt(snapshot.request,snapshot.envelope,mac)
            } catch (_: Exception) { error("Native acknowledgement denied or uncertain") }
            finally { plaintext?.fill(0);protection.close() }
        }
        override fun close() { closed.set(true);used.set(true);protection.close() }
    }
    fun beginActivation(subject: Map<String,String>,sessionCommitDigest: String,sessionRevision: Long): ActivationOperation {
        val context=profile.subject(subject)
        require(NativeSessionStoreProfile.valid(sessionCommitDigest) && sessionRevision>0)
        val snapshot=transaction { db ->
            val pending=read(db) ?: error("Acknowledgement required");check(pending.stage=="ack-prepared")
            transition(db,pending,"activating")
        }
        val nonce=ByteArray(32).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        return ActivationOperation(snapshot,NativeSessionActivation(profile,context,snapshot.request,snapshot.envelope,
            sessionCommitDigest,sessionRevision,nonce))
    }
    inner class ActivationOperation internal constructor(private val snapshot: Snapshot,
        private val verifier: NativeSessionActivation) : AutoCloseable {
        private val operation=NativeActivationGate()
        private fun live() { operation.checkOpen();verifier.checkLive();operation.checkOpen() }
        fun requestBytes(): ByteArray {
            operation.requireRequest();live();transaction { same(it,snapshot) }
            val bytes=verifier.requestBytes();live();operation.requireRequest();return bytes
        }
        fun complete(payload: ByteArray,signature: ByteArray) {
            operation.begin();var attempted=false
            try {
                live();require(payload.size in 1..4096 && signature.size==64)
                val bytes=payload.clone();val proof=signature.clone()
                val verified=verifier.accept(bytes,proof);live()
                transaction { db ->
                    live();check(System.currentTimeMillis()/1000<verified.expiresAt)
                    same(db,snapshot);attempted=true
                    db.execSQL("UPDATE credential SET stage='active',activation=?,activation_signature=?,activation_digest=? WHERE id=1",
                        arrayOf(bytes,proof,verified.digest))
                    db.execSQL("UPDATE metadata SET generation=generation+1 WHERE id=1")
                    check(read(db)?.stage=="active");live();check(System.currentTimeMillis()/1000<verified.expiresAt)
                }
                live();check(System.currentTimeMillis()/1000<verified.expiresAt)
            } catch (_: Exception) { if(attempted)poisoned.set(true);error("Native activation denied or uncertain") }
            finally { close() }
        }
        override fun close() { operation.close() } // Cancellation remains visible to in-flight work.
    }
    /** Only clears the exact pending slot named by a native caller's snapshot.
     * Active logout additionally needs protected server revocation; not supplied. */
    fun clearPending(requestDigest: String,envelopeDigest: String,expectedGeneration: Long): Boolean = transaction { db ->
        val pending=read(db)
        if(pending==null || pending.generation!=expectedGeneration || pending.stage=="active" || pending.request!=requestDigest || pending.envelope!=envelopeDigest)false
        else { db.execSQL("DELETE FROM replacement WHERE id=1");db.execSQL("DELETE FROM credential WHERE id=1");db.execSQL("UPDATE metadata SET generation=generation+1 WHERE id=1");true }
    }
    private fun readReplacement(db: SQLiteDatabase): Snapshot {
        val active=read(db) ?: error("Active session required");check(active.stage=="active")
        return db.rawQuery(NativeSqliteRecordQueries.replacement,null).use {
            check(it.moveToFirst() && it.getLong(4)==active.generation && it.getString(5)==active.request &&
                it.getString(6)==active.envelope && it.getString(7)==active.ciphertextDigest && it.getLong(8) in 37..16420)
            val stage=it.getString(0);val request=it.getString(1);val envelope=it.getString(2);val hash=it.getString(3);val cipher=it.getBlob(9)
            check(stage in setOf("pending","ack-preparing","ack-prepared") && NativeSessionStoreProfile.valid(request) &&
                NativeSessionStoreProfile.valid(envelope) && request!=active.request && envelope!=active.envelope && NativeSessionEnvelope.digest(cipher)==hash)
            val result=Snapshot(active.generation,stage,request,envelope,cipher,hash);check(!it.moveToNext());result
        }
    }
    private fun sameReplacement(db: SQLiteDatabase,expected: Snapshot): Snapshot {
        val current=readReplacement(db)
        check(current.generation==expected.generation && current.stage==expected.stage && current.request==expected.request &&
            current.envelope==expected.envelope && current.ciphertextDigest==expected.ciphertextDigest)
        return current
    }
    private fun transitionReplacement(db: SQLiteDatabase,expected: Snapshot,stage: String): Snapshot {
        sameReplacement(db,expected);db.execSQL("UPDATE replacement SET stage=? WHERE id=1",arrayOf(stage))
        return readReplacement(db)
    }
    internal fun prepareReplacementAcknowledgement(storage: SessionProtection): AcknowledgementOperation {
        require(storage.enrollmentId==profile.enrollmentId)
        var attempted=false
        try {
            val snapshot=transaction { db ->
                val candidate=readReplacement(db);check(candidate.stage=="pending");attempted=true
                transitionReplacement(db,candidate,"ack-preparing")
            }
            return AcknowledgementOperation(snapshot,storage.prepareUnprotect(snapshot.ciphertext),true)
        } catch (_: Exception) {
            if(attempted)poisoned.set(true)
            error("Native replacement acknowledgement preparation denied or uncertain")
        }
    }
    /** Internal native-only renewal completion. Reuses ack-preparing as a burned
     * reservation: a restart cannot automatically replay ACK or activation. */
    internal fun beginReplacementActivation(subject: Map<String,String>,sessionCommitDigest: String,
        sessionRevision: Long): ReplacementActivationOperation =
        beginReplacementActivationAttempt(subject,sessionCommitDigest,sessionRevision,false)
    /** Fresh server receipt/nonce only. No ACK replay, token export or stage reset.
     * The exact existing generation/ciphertext CAS still selects one winner. */
    internal fun beginReplacementActivationRecovery(subject: Map<String,String>,sessionCommitDigest: String,
        sessionRevision: Long): ReplacementActivationOperation =
        beginReplacementActivationAttempt(subject,sessionCommitDigest,sessionRevision,true)
    private fun beginReplacementActivationAttempt(subject: Map<String,String>,sessionCommitDigest: String,
        sessionRevision: Long,recovery: Boolean): ReplacementActivationOperation {
        val context=profile.subject(subject)
        require(NativeSessionStoreProfile.valid(sessionCommitDigest) && sessionRevision>1)
        val snapshot=transaction { db ->
            val candidate=readReplacement(db)
            if(recovery) { check(candidate.stage=="ack-preparing");candidate }
            else { check(candidate.stage=="ack-prepared");transitionReplacement(db,candidate,"ack-preparing") }
        }
        val nonce=ByteArray(32).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        return ReplacementActivationOperation(snapshot,NativeSessionActivation(profile,context,snapshot.request,
            snapshot.envelope,sessionCommitDigest,sessionRevision,nonce))
    }
    internal inner class ReplacementActivationOperation internal constructor(private val snapshot: Snapshot,
        private val verifier: NativeSessionActivation): AutoCloseable {
        private val operation=NativeActivationGate()
        private fun live() { operation.checkOpen();verifier.checkLive();operation.checkOpen() }
        fun requestBytes(): ByteArray {
            operation.requireRequest();live();transaction { sameReplacement(it,snapshot) }
            val bytes=verifier.requestBytes();live();operation.requireRequest();return bytes
        }
        fun complete(payload: ByteArray,signature: ByteArray) {
            operation.begin()
            try {
                live();require(payload.size in 1..4096 && signature.size==64);val bytes=payload.clone();val proof=signature.clone()
                val verified=verifier.accept(bytes,proof)
                transaction { db ->
                    live();check(System.currentTimeMillis()/1000<verified.expiresAt)
                    sameReplacement(db,snapshot)
                    val active=read(db) ?: error("Active session required")
                    val before=db.rawQuery(NativeSqliteRecordQueries.activation,null).use {
                        check(it.moveToFirst())
                        NativeSessionReplacementEvidence.Receipt(active.request,active.envelope,it.getBlob(0),it.getBlob(1),it.getString(2))
                    }
                    NativeSessionReplacementEvidence.verify(profile,before,
                        NativeSessionReplacementEvidence.Receipt(snapshot.request,snapshot.envelope,bytes,proof,verified.digest),
                        System.currentTimeMillis()/1000)
                    live();check(System.currentTimeMillis()/1000<verified.expiresAt)
                    db.execSQL("UPDATE credential SET request=?,envelope=?,ciphertext=?,ciphertext_digest=?,stage='active',activation=?,activation_signature=?,activation_digest=? WHERE id=1",
                        arrayOf(snapshot.request,snapshot.envelope,snapshot.ciphertext,snapshot.ciphertextDigest,bytes,proof,verified.digest))
                    db.execSQL("DELETE FROM replacement WHERE id=1")
                    db.execSQL("UPDATE metadata SET generation=generation+1 WHERE id=1")
                    val next=read(db) ?: error("Missing activation")
                    check(next.generation==snapshot.generation+1 && next.request==snapshot.request && next.envelope==snapshot.envelope)
                    live();check(System.currentTimeMillis()/1000<verified.expiresAt)
                }
                live();check(System.currentTimeMillis()/1000<verified.expiresAt)
            } catch (_: Exception) { poisoned.set(true);error("Native replacement activation denied or uncertain") }
            finally { close() }
        }
        override fun close() { operation.close() }
        override fun toString()="NativeReplacementActivationOperation [redacted]"
    }
    fun inspectGeneration(): Long=transaction { meta(it) }
    /** Capture before revocation/navigation begins. This is local credential
     * removal only: callers must separately revoke the server session. Never
     * deletes registration/owner keys, and exposes no credential material. */
    fun prepareLocalLogout(): LocalLogoutOperation = try {
        LocalLogoutOperation(transaction { read(it) })
    } catch (_: Exception) { error("Native logout preparation unavailable") }

    inner class LocalLogoutOperation internal constructor(private val snapshot: Snapshot?) : AutoCloseable {
        private val used=AtomicBoolean(false)
        /** False means the captured slot is empty or has changed. An uncertain
         * commit throws; do not report server logout or automatically retry. */
        fun complete(): Boolean {
            check(used.compareAndSet(false,true)) { "Native logout already consumed" }
            val expected=snapshot ?: return false
            return try {
                transaction { db ->
                    val current=read(db)
                    if(current==null || current.generation!=expected.generation ||
                        current.stage!=expected.stage || current.request!=expected.request ||
                        current.envelope!=expected.envelope || current.ciphertextDigest!=expected.ciphertextDigest)false
                    else {
                        db.execSQL("DELETE FROM replacement WHERE id=1");db.execSQL("DELETE FROM credential WHERE id=1")
                        db.execSQL("UPDATE metadata SET generation=generation+1 WHERE id=1")
                        true
                    }
                }
            } catch (_: Exception) { error("Native local logout denied or uncertain") }
        }
        override fun close() { used.set(true) }
        override fun toString()="NativeLocalLogoutOperation [redacted]"
    }
    /** Internal recipient pipeline only. No promotion, ACK, token getter or
     * account grant. The active slot and its generation are left untouched. */
    internal fun prepareReplacementStaging(): ReplacementStagingOperation = try {
        val active=transaction { read(it) ?: error("Active session required") }
        check(active.stage=="active");ReplacementStagingOperation(active)
    } catch (_: Exception) { error("Native replacement preparation unavailable") }
    internal inner class ReplacementStagingOperation internal constructor(private val expected: Snapshot) : AutoCloseable {
        private val operation=NativeActivationGate()
        fun stage(record: NativeSessionRecipient.PendingRecord) {
            operation.begin()
            var attempted=false
            val cipher=record.encryptedBytes()
            try {
                operation.checkOpen()
                require(record.enrollmentId==profile.enrollmentId && record.accountRef==profile.accountRef && record.deviceRef==profile.deviceRef &&
                    cipher.size in 37..16420 && NativeSessionStoreProfile.valid(record.requestDigest) && NativeSessionStoreProfile.valid(record.envelopeDigest) &&
                    record.requestDigest!=expected.request && record.envelopeDigest!=expected.envelope)
                transaction { db ->
                    operation.checkOpen()
                    same(db,expected);check(expected.stage=="active")
                    db.rawQuery("SELECT base_generation FROM replacement WHERE id=1",null).use {
                        if(it.moveToFirst())check(it.getLong(0)<expected.generation && !it.moveToNext())
                    }
                    operation.checkOpen();attempted=true
                    db.execSQL("INSERT INTO replacement(id,base_generation,stage,base_request,base_envelope,base_ciphertext_digest,request,envelope,ciphertext,ciphertext_digest) VALUES(1,?,'pending',?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET base_generation=excluded.base_generation,stage='pending',base_request=excluded.base_request,base_envelope=excluded.base_envelope,base_ciphertext_digest=excluded.base_ciphertext_digest,request=excluded.request,envelope=excluded.envelope,ciphertext=excluded.ciphertext,ciphertext_digest=excluded.ciphertext_digest WHERE replacement.base_generation < excluded.base_generation",
                        arrayOf(expected.generation,expected.request,expected.envelope,expected.ciphertextDigest,record.requestDigest,record.envelopeDigest,cipher,NativeSessionEnvelope.digest(cipher)))
                    db.rawQuery("SELECT changes()",null).use { check(it.moveToFirst() && it.getLong(0)==1L) }
                    same(db,expected);operation.checkOpen()
                }
                operation.checkOpen()
            } catch (_: Exception) {
                if(attempted)poisoned.set(true)
                error("Native replacement staging denied or uncertain")
            } finally { cipher.fill(0);close() }
        }
        override fun close() { operation.close() }
        override fun toString()="NativeReplacementStagingOperation [redacted]"
    }
    override fun toString()="DurableNativeSessionStore [redacted]"
    companion object {
        private fun syncDirectory(dir: File) {
            val fd=Os.open(dir.path,OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW,0)
            try { check(OsConstants.S_ISDIR(Os.fstat(fd).st_mode));Os.fsync(fd) } finally { Os.close(fd) }
        }
        private fun location(context: Context,profile: NativeSessionStoreProfile)=File(context.applicationContext.noBackupFilesDir.canonicalFile,"native-session-"+profile.digest)
        fun createForAuthorizedEnrollment(context: Context,profile: NativeSessionStoreProfile): DurableNativeSessionStore {
            profile.check();val dir=location(context,profile)
            // Native creation applies private permissions atomically; EEXIST denies.
            Os.mkdir(dir.path,448)
            val file=File(dir,"session.sqlite3")
            val store=DurableNativeSessionStore(dir,profile);store.requireNoEnrollmentSidecars()
            profile.check()
            val descriptor=Os.open(file.path,OsConstants.O_WRONLY or OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_NOFOLLOW,384)
            try { Os.fsync(descriptor) } finally { Os.close(descriptor) }
            store.checkPath()
            SQLiteDatabase.openDatabase(file.path,null,SQLiteDatabase.OPEN_READWRITE or SQLiteDatabase.NO_LOCALIZED_COLLATORS).use { db ->
                NativeSqliteConnectionPolicy.apply(db)
                db.beginTransaction()
                try {
                    NativeSqliteSchemaPolicy.create(db)
                    db.execSQL("PRAGMA user_version=3")
                    db.execSQL("INSERT INTO metadata VALUES(1,?,1)",arrayOf(profile.digest));NativeSqliteSchemaPolicy.verify(db);NativeSqliteConnectionPolicy.verifyStoreVersion(db);profile.check();db.setTransactionSuccessful()
                } finally { db.endTransaction() }
            }
            syncDirectory(dir);syncDirectory(dir.parentFile!!)
            store.inspectStage();return store
        }
        fun openExisting(context: Context,profile: NativeSessionStoreProfile): DurableNativeSessionStore =
            DurableNativeSessionStore(location(context,profile),profile).also { it.inspectStage() }
    }
}
