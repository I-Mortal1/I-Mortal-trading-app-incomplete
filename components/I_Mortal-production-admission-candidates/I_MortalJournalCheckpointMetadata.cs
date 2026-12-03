// I_Mortal unselected PUBLIC checksum validator; never authorization or storage.
using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace IMortal.NativeDeviceSession.Server;

// Trusted native boundary only. Expectations must already be independently
// authenticated; matching metadata does not prove commit, trust or state integrity.
internal static class I_MortalJournalCheckpointMetadata
{
    internal static void RequireMatchingMetadata(
        long previousSequence, ReadOnlySpan<byte> previousHead, long writerGeneration,
        ReadOnlySpan<byte> authorityNamespace, ReadOnlySpan<byte> account,
        ReadOnlySpan<byte> scope, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> commandDigest,
        string operation, ReadOnlySpan<byte> requestId, ReadOnlySpan<byte> recordDigest,
        long? expiresAt, string decision, long returnedSequence,
        ReadOnlySpan<byte> returnedHead, long returnedGeneration)
    {
        try
        {
            if(previousSequence<0 || previousSequence>long.MaxValue-2 || writerGeneration<=0)
                throw new FormatException();
            RequireDigest(previousHead); RequireDigest(returnedHead);
            RequireDigest(authorityNamespace); RequireDigest(account); RequireDigest(scope);
            RequireDigest(nonce); RequireDigest(commandDigest);
            byte operationTag=operation switch
            {
                "check"=>1,"begin"=>2,"publish"=>3,"consume"=>4,"abandon"=>5,
                _=>throw new FormatException()
            };
            byte outcomeTag=decision switch
            {
                "current"=>1,"committed"=>2,"denied"=>3,_=>throw new FormatException()
            };
            if(decision!="denied" && decision!=(operation=="check"?"current":"committed"))
                throw new FormatException();
            if(operation=="check")
            {
                if(!requestId.IsEmpty)throw new FormatException();
            }
            else RequireDigest(requestId);
            if(operation is "begin" or "publish" or "consume")RequireDigest(recordDigest);
            else if(!recordDigest.IsEmpty)throw new FormatException();
            if(operation is "begin" or "consume")
            {
                // Shape only. Independently trusted time and <=60s authorization
                // must be checked at the native effect boundary, not by this hash.
                if(!expiresAt.HasValue || expiresAt.Value<=0 || expiresAt.Value>9007199254740991L)
                    throw new FormatException();
            }
            else if(expiresAt.HasValue)throw new FormatException();
            if(returnedGeneration!=writerGeneration)throw new FormatException();
            if(returnedSequence==previousSequence)
            {
                // A no-mutation denial is NOT permission to refund/retry a burned
                // independent command. External outcome reconciliation still applies.
                if(decision!="denied" || !CryptographicOperations.FixedTimeEquals(previousHead,returnedHead))
                    throw new FormatException();
                return;
            }
            if(returnedSequence!=previousSequence+1)throw new FormatException();
            // All data is public metadata. No private keys, shares or signing here.
            ReadOnlySpan<byte> domain=Encoding.UTF8.GetBytes("I_Mortal:AUTHENTICATION-JOURNAL-CHECKPOINT:V1\n");
            Span<byte> frame=stackalloc byte[domain.Length+32+16+160+2+64+8];
            frame.Clear();int offset=0;
            Put(frame,ref offset,domain);Put(frame,ref offset,previousHead);
            BinaryPrimitives.WriteInt64BigEndian(frame.Slice(offset,8),returnedSequence);offset+=8;
            BinaryPrimitives.WriteInt64BigEndian(frame.Slice(offset,8),writerGeneration);offset+=8;
            Put(frame,ref offset,authorityNamespace);Put(frame,ref offset,account);
            Put(frame,ref offset,scope);Put(frame,ref offset,nonce);Put(frame,ref offset,commandDigest);
            frame[offset++]=operationTag;frame[offset++]=outcomeTag;
            if(!requestId.IsEmpty)requestId.CopyTo(frame.Slice(offset,32));offset+=32;
            if(!recordDigest.IsEmpty)recordDigest.CopyTo(frame.Slice(offset,32));offset+=32;
            BinaryPrimitives.WriteInt64BigEndian(frame.Slice(offset,8),expiresAt??0);offset+=8;
            if(offset!=frame.Length)throw new FormatException();
            Span<byte> computed=stackalloc byte[32];SHA256.HashData(frame,computed);
            if(!CryptographicOperations.FixedTimeEquals(computed,returnedHead))throw new FormatException();
        }
        catch{throw new InvalidOperationException("I_MORTAL_CHECKPOINT_METADATA_DENIED_OR_UNCERTAIN");}
    }
    private static void RequireDigest(ReadOnlySpan<byte> value)
    {
        if(value.Length!=32)throw new FormatException();
        byte combined=0;foreach(byte b in value)combined|=b;
        if(combined==0)throw new FormatException();
    }
    private static void Put(Span<byte> frame,ref int offset,ReadOnlySpan<byte> value)
    {
        value.CopyTo(frame.Slice(offset,value.Length));offset+=value.Length;
    }
}
