using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace IMortal.DeviceKeys;

/// <summary>Public readback for a dedicated TPM 2.0 registration key agreement
/// object. The protected native broker supplies authenticated TPM evidence.</summary>
[SupportedOSPlatform("linux")]
internal static class LinuxTpmRegistrationEncryptionRoot
{
    // TPM fixed | parent fixed | sensitive-data origin | admin with policy |
    // decrypt/key agreement. All other attributes, including signing, are denied.
    private const uint ObjectAttributes = 0x000200b2;
    private const ushort Ecc = 0x0023;
    private const ushort Sha256 = 0x000b;
    private const ushort Null = 0x0010;
    private const ushort P256 = 0x0003;

    /// <summary>Build only the public TPMT_PUBLIC input to TPM2_Create.
    /// The protected broker authenticates the parent and verifies the policy
    /// digest against the approved key agreement command policy.</summary>
    internal static byte[] BuildCreationTemplate(ReadOnlySpan<byte> approvedPolicyDigest)
    {
        if (approvedPolicyDigest.Length != 32) throw InvalidEvidence();
        var template = new byte[54];
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(0, 2), Ecc);
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(2, 2), Sha256);
        BinaryPrimitives.WriteUInt32BigEndian(template.AsSpan(4, 4), ObjectAttributes);
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(8, 2), 32);
        approvedPolicyDigest.CopyTo(template.AsSpan(10, 32));
        if (template.AsSpan(10, 32).IndexOfAnyExcept((byte)0) < 0) throw InvalidEvidence();
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(42, 2), Null);
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(44, 2), Null);
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(46, 2), P256);
        BinaryPrimitives.WriteUInt16BigEndian(template.AsSpan(48, 2), Null);
        // The two empty TPM2B coordinates request a new hardware-generated point.
        return template;
    }

    internal static byte[] ReadBackForAuthorizedEnrollment(
        ReadOnlySpan<byte> publicArea, ReadOnlySpan<byte> expectedName,
        ReadOnlySpan<byte> expectedPolicyDigest)
    {
        DeviceEnrollmentAdmission.RequireAccepted();
        if (!OperatingSystem.IsLinux() || !File.Exists("/dev/tpmrm0"))
            throw new PlatformNotSupportedException("REGISTRATION_TPM_RESOURCE_MANAGER_REQUIRED");
        return ValidatePublicEvidence(publicArea, expectedName, expectedPolicyDigest);
    }

    internal static byte[] ValidatePublicEvidence(
        ReadOnlySpan<byte> publicArea, ReadOnlySpan<byte> expectedName,
        ReadOnlySpan<byte> expectedPolicyDigest)
    {
        if (publicArea.Length is < 56 or > 118 || expectedName.Length != 34 ||
            expectedPolicyDigest.Length != 32)
            throw InvalidEvidence();
        var area = publicArea.ToArray();
        var name = expectedName.ToArray();
        var policy = expectedPolicyDigest.ToArray();
        if (policy.AsSpan().IndexOfAnyExcept((byte)0) < 0) throw InvalidEvidence();
        Span<byte> computedName = stackalloc byte[34];
        BinaryPrimitives.WriteUInt16BigEndian(computedName, Sha256);
        SHA256.HashData(area, computedName[2..]);
        if (!CryptographicOperations.FixedTimeEquals(name, computedName))
            throw InvalidEvidence();

        var offset = 0;
        if (ReadUInt16(area, ref offset) != Ecc || ReadUInt16(area, ref offset) != Sha256 ||
            ReadUInt32(area, ref offset) != ObjectAttributes || ReadUInt16(area, ref offset) != 32 ||
            !CryptographicOperations.FixedTimeEquals(policy, ReadBytes(area, ref offset, 32)))
            throw InvalidEvidence();
        // No symmetric algorithm, signing scheme, or KDF is embedded in this
        // unrestricted agreement object. The broker verifies the command policy.
        if (ReadUInt16(area, ref offset) != Null || ReadUInt16(area, ref offset) != Null ||
            ReadUInt16(area, ref offset) != P256 || ReadUInt16(area, ref offset) != Null)
            throw InvalidEvidence();
        var x = ReadCoordinate(area, ref offset);
        var y = ReadCoordinate(area, ref offset);
        if (offset != area.Length) throw InvalidEvidence();

        using var publicKey = ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = x, Y = y },
        });
        return publicKey.ExportSubjectPublicKeyInfo();
    }

    private static byte[] ReadCoordinate(ReadOnlySpan<byte> data, ref int offset)
    {
        var length = ReadUInt16(data, ref offset);
        if (length is < 1 or > 32) throw InvalidEvidence();
        var value = new byte[32];
        ReadBytes(data, ref offset, length).CopyTo(value.AsSpan(32 - length));
        return value;
    }

    private static ushort ReadUInt16(ReadOnlySpan<byte> data, ref int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(ReadBytes(data, ref offset, 2));

    private static uint ReadUInt32(ReadOnlySpan<byte> data, ref int offset) =>
        BinaryPrimitives.ReadUInt32BigEndian(ReadBytes(data, ref offset, 4));

    private static ReadOnlySpan<byte> ReadBytes(ReadOnlySpan<byte> data, ref int offset, int length)
    {
        if (length > data.Length - offset) throw InvalidEvidence();
        var value = data.Slice(offset, length);
        offset += length;
        return value;
    }

    private static CryptographicException InvalidEvidence() =>
        new("REGISTRATION_TPM_PUBLIC_EVIDENCE_INVALID");
}
