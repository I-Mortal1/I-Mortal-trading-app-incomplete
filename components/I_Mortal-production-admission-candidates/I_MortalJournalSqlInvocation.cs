// I_Mortal unselected typed PUBLIC parameter mapping, not a database executor.
using System;
using System.Linq;

namespace IMortal.NativeDeviceSession.Server;

internal sealed class I_MortalJournalSqlInvocation
{
    // Fixed schema/function, positional parameters and explicit PostgreSQL types.
    // Never interpolate a request, identifier, scope, checkpoint or operation.
    internal const string Statement=
        "SELECT decision,checkpoint_sequence,checkpoint_head,generation FROM "+
        "imortal_authentication_journal_v1.apply_fenced("+
        "$1::bytea,$2::bytea,$3::bytea,$4::bytea,$5::bytea,$6::text,"+
        "$7::bytea,$8::bytea,$9::bigint,$10::bigint,$11::bytea,$12::bigint)";
    private readonly byte[] authorityNamespace,account,scope,nonce,commandDigest,expectedHead;
    private readonly byte[]? requestId,recordDigest;
    private readonly string operation;
    private readonly long? expiresAt;
    private readonly long expectedSequence,writerGeneration;
    internal string Kind=>"unverified-sql-parameters-not-execution-or-authority";

    private I_MortalJournalSqlInvocation(I_MortalJournalOperation command,
        I_MortalAdmissionScope admitted,long sequence,byte[] head,long generation)
    {
        var values=admitted.Snapshot();
        authorityNamespace=Convert.FromHexString(values["authority_namespace"]);
        account=Convert.FromHexString(values["account_digest"]);
        scope=Convert.FromHexString(command.ScopeFingerprint);
        nonce=Convert.FromHexString(command.Nonce);
        commandDigest=Convert.FromHexString(command.OperationDigest);
        operation=command.Operation;
        requestId=command.Id is null?null:Convert.FromHexString(command.Id);
        recordDigest=command.RecordDigest is null?null:Convert.FromHexString(command.RecordDigest);
        expiresAt=command.ExpiresAt;expectedSequence=sequence;
        expectedHead=head.ToArray();writerGeneration=generation;
    }
    // Expectations are independently authenticated native inputs, never fields
    // added to app/client wire. This method cannot establish their authenticity.
    internal static I_MortalJournalSqlInvocation Create(I_MortalJournalOperation command,
        I_MortalAdmissionScope independentlyAdmittedScope,long expectedSequence,
        byte[] expectedHead,long writerGeneration)
    {
        try
        {
            if(command is null || independentlyAdmittedScope is null ||
                expectedHead is not {Length:32} || expectedSequence<0 ||
                expectedSequence>long.MaxValue-2 || writerGeneration<=0 ||
                command.ScopeFingerprint!=independentlyAdmittedScope.Fingerprint)
                throw new FormatException();
            var head=expectedHead.ToArray();
            if(!head.Any(b=>b!=0))throw new FormatException();
            // Reparse the detached canonical operation with the same admitted
            // scope. The resulting digest/fields, not caller overrides, are bound.
            var exact=I_MortalJournalOperation.Parse(command.CanonicalWire,independentlyAdmittedScope);
            return new(exact,independentlyAdmittedScope,expectedSequence,head,writerGeneration);
        }
        catch{throw new InvalidOperationException("I_MORTAL_JOURNAL_SQL_PARAMETERS_DENIED");}
    }
    // Native driver must bind these as positional parameters with the exact
    // types in Statement; null means SQL NULL (not zero bytes/empty text).
    // Each snapshot is detached. Never expose it as a model tool or generic SQL API.
    internal object?[] SnapshotValues()=>new object?[]
    {
        authorityNamespace.ToArray(),account.ToArray(),scope.ToArray(),nonce.ToArray(),
        commandDigest.ToArray(),operation,requestId?.ToArray(),recordDigest?.ToArray(),
        expiresAt,expectedSequence,expectedHead.ToArray(),writerGeneration
    };
}
