// I_Mortal unselected PUBLIC receipt decoder; no authority or service supplied.
using System;
using System.Globalization;
using System.Linq;

namespace IMortal.NativeDeviceSession.Server;

internal sealed class I_MortalJournalCheckpointReceipt
{
    private readonly byte[] checkpointHead;
    internal string Kind=>"unverified-checkpoint-metadata-not-commit-or-authority";
    internal string Decision {get;}
    internal long Sequence {get;}
    internal long WriterGeneration {get;}
    internal byte[] Head=>checkpointHead.ToArray();
    private I_MortalJournalCheckpointReceipt(string decision,long sequence,byte[] head,long generation)
    {Decision=decision;Sequence=sequence;checkpointHead=head.ToArray();WriterGeneration=generation;}

    // Native service boundary ONLY. Independently authenticate expectation and
    // exact command ownership before SQL; never obtain them from this receipt.
    internal static I_MortalJournalCheckpointReceipt DecodeMetadata(byte[] input,
        I_MortalJournalOperation command,I_MortalAdmissionScope independentlyAdmittedScope,
        long expectedSequence,byte[] expectedHead,long expectedWriterGeneration)
    {
        try
        {
            if(input is not {Length:>0 and <=1024} || command is null ||
                independentlyAdmittedScope is null || expectedHead is not {Length:32})
                throw new FormatException();
            // Detach mutable caller arrays before parsing or validation.
            var exact=input.ToArray();var previous=expectedHead.ToArray();
            var values=I_MortalPublicWire.Parse(exact,1024);
            if(!values.Keys.SequenceEqual(new[]{"checkpoint_head","checkpoint_sequence","decision",
                    "nonce","protocol","request_digest","writer_generation"}) ||
                values["protocol"]!="imortal-authentication-journal-checkpoint-metadata-v1" ||
                values["nonce"]!=command.Nonce || values["request_digest"]!=command.OperationDigest ||
                command.ScopeFingerprint!=independentlyAdmittedScope.Fingerprint ||
                !I_MortalPublicWire.Hex(values["checkpoint_head"]))throw new FormatException();
            long sequence=Number(values["checkpoint_sequence"],true);
            long generation=Number(values["writer_generation"],false);
            var head=Convert.FromHexString(values["checkpoint_head"]);
            var scope=independentlyAdmittedScope.Snapshot();
            I_MortalJournalCheckpointMetadata.RequireMatchingMetadata(
                expectedSequence,previous,expectedWriterGeneration,
                Convert.FromHexString(scope["authority_namespace"]),Convert.FromHexString(scope["account_digest"]),
                Convert.FromHexString(command.ScopeFingerprint),Convert.FromHexString(command.Nonce),
                Convert.FromHexString(command.OperationDigest),command.Operation,
                command.Id is null?Array.Empty<byte>():Convert.FromHexString(command.Id),
                command.RecordDigest is null?Array.Empty<byte>():Convert.FromHexString(command.RecordDigest),
                command.ExpiresAt,values["decision"],sequence,head,generation);
            // No expectation mutation, CAS, retry, refund or success authority.
            return new(values["decision"],sequence,head,generation);
        }
        catch{throw new InvalidOperationException("I_MORTAL_CHECKPOINT_RECEIPT_DENIED_OR_UNCERTAIN");}
    }
    private static long Number(string value,bool allowZero)
    {
        // PostgreSQL bigint: do not truncate checkpoint sequence to JS safe-int.
        if(value.Length is <1 or >19 || value.Any(c=>c<'0'||c>'9') ||
            (value.Length>1 && value[0]=='0') ||
            !long.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out var parsed) ||
            parsed<0 || (!allowZero && parsed==0))throw new FormatException();
        return parsed;
    }
}
