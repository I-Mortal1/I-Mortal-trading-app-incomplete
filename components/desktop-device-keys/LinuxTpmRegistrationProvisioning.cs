using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace IMortal.DeviceKeys;

// These ports belong to the admitted native host. The TPM broker authenticates
// its enrolled parent, opens an encrypted authorization session, and durably
// reserves the operation before issuing TPM2_Create. Its reply is public data.
// The broker uses requestBinding as TPM2_Create outsideInfo and as
// TPM2_CertifyCreation qualifying data.
internal interface ILinuxRegistrationTpmBroker
{
    LinuxRegistrationTpmEvidence CreateRegistrationChild(
        Guid operationId, Guid registrationId, ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> expectedParentName, ReadOnlySpan<byte> publicTemplate,
        ReadOnlySpan<byte> requestBinding);
}

// The verifier uses enrolled attestation trust and current one-use authorization.
// It verifies the TPMT_SIGNATURE over the exact TPMS_ATTEST bytes with the
// enrolled attestation key, checks the object Name and qualifying data, then
// checks the signed creation hash against the exact TPMS_CREATION_DATA bytes.
// Creation data must contain the expected parent Name and outsideInfo.
internal interface ILinuxRegistrationTpmEvidenceVerifier
{
    void RequireCurrentCreation(
        Guid operationId, Guid registrationId, ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> parentName, ReadOnlySpan<byte> objectName,
        ReadOnlySpan<byte> templateDigest, ReadOnlySpan<byte> requestBinding,
        ReadOnlySpan<byte> creationData, ReadOnlySpan<byte> creationAttestation,
        ReadOnlySpan<byte> attestationSignature);
}

// TPM structures are raw marshaled bytes without an outer TPM2B length prefix.
internal sealed record LinuxRegistrationTpmEvidence(
    byte[] ParentName, byte[] ObjectName, byte[] PublicArea,
    byte[] CreationData, byte[] CreationAttestation, byte[] AttestationSignature);

/// <summary>Protected Linux registration provisioning composition candidate.
/// The enrollment gate denies until the broker and verifier are independently
/// admitted. App processes have no access to the broker's private TPM state.</summary>
[SupportedOSPlatform("linux")]
internal sealed class LinuxTpmRegistrationProvisioning
{
    private readonly ILinuxRegistrationTpmBroker broker;
    private readonly ILinuxRegistrationTpmEvidenceVerifier verifier;

    internal LinuxTpmRegistrationProvisioning(
        ILinuxRegistrationTpmBroker broker, ILinuxRegistrationTpmEvidenceVerifier verifier)
    {
        this.broker = broker ?? throw new ArgumentNullException(nameof(broker));
        this.verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
    }

    internal byte[] ProvisionForAuthorizedEnrollment(
        Guid operationId, Guid registrationId, ReadOnlySpan<byte> challenge,
        ReadOnlySpan<byte> expectedParentName, ReadOnlySpan<byte> approvedPolicyDigest)
    {
        DeviceEnrollmentAdmission.RequireAccepted();
        if (!OperatingSystem.IsLinux() || !File.Exists("/dev/tpmrm0"))
            throw new PlatformNotSupportedException("REGISTRATION_TPM_RESOURCE_MANAGER_REQUIRED");
        if (operationId == Guid.Empty || registrationId == Guid.Empty || operationId == registrationId ||
            challenge.Length != 32 || expectedParentName.Length != 34 || approvedPolicyDigest.Length != 32)
            throw InvalidEvidence();
        var nonce = challenge.ToArray();
        var parentName = expectedParentName.ToArray();
        var policy = approvedPolicyDigest.ToArray();
        if (nonce.AsSpan().IndexOfAnyExcept((byte)0) < 0 || parentName[0] != 0 || parentName[1] != 0x0b ||
            parentName.AsSpan(2).IndexOfAnyExcept((byte)0) < 0)
            throw InvalidEvidence();
        var template = LinuxTpmRegistrationEncryptionRoot.BuildCreationTemplate(policy);
        var templateDigest = SHA256.HashData(template);
        using var transcript = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        transcript.AppendData("I-MORTAL:LINUX-REGISTRATION-TPM-CREATE:V1\n"u8);
        transcript.AppendData(operationId.ToByteArray(bigEndian: true));
        transcript.AppendData(registrationId.ToByteArray(bigEndian: true));
        transcript.AppendData(nonce);
        transcript.AppendData(parentName);
        transcript.AppendData(templateDigest);
        var requestBinding = transcript.GetHashAndReset();

        var response = broker.CreateRegistrationChild(
            operationId, registrationId, nonce, parentName, template, requestBinding);
        if (response is null || response.ParentName is not { Length: 34 } ||
            response.ObjectName is not { Length: 34 } || response.PublicArea is not { Length: >= 56 and <= 118 } ||
            response.CreationData is not { Length: >= 1 and <= 4096 } ||
            response.CreationAttestation is not { Length: >= 1 and <= 4096 } ||
            response.AttestationSignature is not { Length: >= 1 and <= 1024 })
            throw InvalidEvidence();
        var observedParent = (byte[])response.ParentName.Clone();
        var objectName = (byte[])response.ObjectName.Clone();
        var area = (byte[])response.PublicArea.Clone();
        var creationData = (byte[])response.CreationData.Clone();
        var attestation = (byte[])response.CreationAttestation.Clone();
        var signature = (byte[])response.AttestationSignature.Clone();
        if (!CryptographicOperations.FixedTimeEquals(parentName, observedParent))
            throw InvalidEvidence();

        CheckCreationAttestationBinding(attestation, creationData, objectName, requestBinding);
        // The verified object Name identifies this exact public area.
        var publicKey = LinuxTpmRegistrationEncryptionRoot.ValidatePublicEvidence(area, objectName, policy);
        verifier.RequireCurrentCreation(operationId, registrationId, nonce, observedParent,
            objectName, templateDigest, requestBinding, creationData, attestation, signature);
        return publicKey;
    }

    private static void CheckCreationAttestationBinding(
        ReadOnlySpan<byte> attestation, ReadOnlySpan<byte> creationData,
        ReadOnlySpan<byte> objectName, ReadOnlySpan<byte> requestBinding)
    {
        const uint tpmGenerated = 0xff544347;
        const ushort attestCreation = 0x801a;
        const int clockInfoLength = 17;
        const int firmwareVersionLength = 8;
        if (attestation.Length < 6 ||
            BinaryPrimitives.ReadUInt32BigEndian(attestation) != tpmGenerated ||
            BinaryPrimitives.ReadUInt16BigEndian(attestation[4..]) != attestCreation)
            throw InvalidEvidence();

        var fields = attestation[6..];
        var qualifiedSigner = ReadSizedField(ref fields);
        var qualifyingData = ReadSizedField(ref fields);
        if (qualifiedSigner.IsEmpty || qualifiedSigner.Length > 68 ||
            !CryptographicOperations.FixedTimeEquals(qualifyingData, requestBinding) ||
            fields.Length < clockInfoLength + firmwareVersionLength || fields[clockInfoLength - 1] != 1)
            throw InvalidEvidence();

        fields = fields[(clockInfoLength + firmwareVersionLength)..];
        var certifiedName = ReadSizedField(ref fields);
        var certifiedCreationHash = ReadSizedField(ref fields);
        if (!fields.IsEmpty ||
            !CryptographicOperations.FixedTimeEquals(certifiedName, objectName) ||
            !CryptographicOperations.FixedTimeEquals(certifiedCreationHash, SHA256.HashData(creationData)))
            throw InvalidEvidence();
    }

    private static ReadOnlySpan<byte> ReadSizedField(ref ReadOnlySpan<byte> fields)
    {
        if (fields.Length < 2)
            throw InvalidEvidence();
        var length = BinaryPrimitives.ReadUInt16BigEndian(fields);
        if (length > fields.Length - 2)
            throw InvalidEvidence();
        var value = fields.Slice(2, length);
        fields = fields[(2 + length)..];
        return value;
    }

    private static CryptographicException InvalidEvidence() =>
        new("REGISTRATION_TPM_CREATION_EVIDENCE_INVALID");
}
