using System.Security.Cryptography;

namespace IMortal.NativeSessionStorage;

public enum NativeCredentialStage { Empty = 0, Pending = 1, Active = 2 }
public sealed record NativeCredentialStatus(NativeCredentialStage Stage, long Generation)
{
    public override string ToString() => $"NativeCredentialStatus [{Stage}]";
}
internal sealed class NativeStoredRecord : IDisposable
{
    internal long Generation, Created, Updated;
    internal NativeCredentialStage Stage;
    internal string? Request, Envelope, Activation;
    internal byte[] Token = [], Payload = [], Signature = [];
    internal byte[] Encode(byte[] profile)
    {
        var result = new byte[8192];
        try
        {
            using var stream = new MemoryStream(result, true);
            using var writer = new BinaryWriter(stream);
            writer.Write("IMNS001\0"u8); writer.Write(profile); writer.Write(Generation);
            writer.Write(Created); writer.Write(Updated); writer.Write((byte)Stage);
            foreach (var value in new[] { Request, Envelope, Activation }) { writer.Write(value is not null); if (value is not null) writer.Write(Convert.FromHexString(value)); }
            writer.Write((byte)Token.Length); writer.Write(Token);
            writer.Write((ushort)Payload.Length); writer.Write(Payload);
            writer.Write((byte)Signature.Length); writer.Write(Signature);
            return result.AsSpan(0, (int)stream.Position).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(result); }
    }
    internal static NativeStoredRecord Decode(byte[] bytes, byte[] profile)
    {
        var record = new NativeStoredRecord();
        try
        {
            if (bytes.Length is < 68 or > 8192) throw new CryptographicException();
            using var stream = new MemoryStream(bytes, false); using var reader = new BinaryReader(stream);
            byte[] Exact(int length) { var value = reader.ReadBytes(length); if (value.Length != length) throw new CryptographicException(); return value; }
            if (!Exact(8).SequenceEqual("IMNS001\0"u8.ToArray()) || !CryptographicOperations.FixedTimeEquals(Exact(32), profile)) throw new CryptographicException();
            record.Generation = reader.ReadInt64(); record.Created = reader.ReadInt64(); record.Updated = reader.ReadInt64(); record.Stage = (NativeCredentialStage)reader.ReadByte();
            string? Hash() { var present = reader.ReadByte(); if (present > 1) throw new CryptographicException(); return present == 1 ? Convert.ToHexStringLower(Exact(32)) : null; }
            record.Request = Hash(); record.Envelope = Hash(); record.Activation = Hash();
            record.Token = Exact(reader.ReadByte()); var payloadLength = reader.ReadUInt16();
            if (payloadLength > 4096) throw new CryptographicException();
            record.Payload = Exact(payloadLength); record.Signature = Exact(reader.ReadByte());
            if (stream.Position != stream.Length || record.Generation < 1 || record.Created < 0 || record.Updated < record.Created ||
                record.Stage is < NativeCredentialStage.Empty or > NativeCredentialStage.Active) throw new CryptographicException();
            if (record.Stage == NativeCredentialStage.Empty)
            {
                if (record.Token.Length != 0 || record.Envelope is not null || record.Activation is not null || record.Payload.Length != 0 || record.Signature.Length != 0) throw new CryptographicException();
            }
            else if (record.Token.Length != 32 || record.Request is null || record.Envelope is null ||
                (record.Stage == NativeCredentialStage.Pending && (record.Activation is not null || record.Payload.Length != 0 || record.Signature.Length != 0)) ||
                (record.Stage == NativeCredentialStage.Active && (record.Activation is null || record.Payload.Length == 0 || record.Signature.Length != 64))) throw new CryptographicException();
            return record;
        }
        catch { record.Dispose(); throw new CryptographicException("Native encrypted record invalid."); }
    }
    public void Dispose() { foreach (var value in new[] { Token, Payload, Signature }) CryptographicOperations.ZeroMemory(value); }
}
