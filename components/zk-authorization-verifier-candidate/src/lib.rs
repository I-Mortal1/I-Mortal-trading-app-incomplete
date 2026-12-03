//! I_Mortal unbuilt verifier-only diagnostic candidate. NOT production admission.
//! No prover, witness, credentials, filesystem, environment, network or signing
//! interfaces. A caller-selected image/journal is NOT an authorization policy.
//! Independently admitted TEE composition must supply immutable enrolled expected
//! values, current trust and durable single-use handling at each action boundary.
#![forbid(unsafe_code)]
#![no_std]

// I_Mortal: no target, feature, caller flag or environment bypass.
// This denies crate production; Cargo dependency execution still needs an
// independently admitted build sandbox before any approved diagnostic.
compile_error!("I_Mortal_PREBUILD_SECURITY_DENIED");

extern crate alloc;

use risc0_zkvm::{sha::Digest, Groth16Receipt, InnerReceipt, MaybePruned, Receipt};

// Exact 3.1.0 Groth16 parameter digest from the reviewed upstream stable-digest
// test. Use canonical digest bytes so the backing words use native byte order.
// A public receipt's matching claim is NOT proof; full verification below is
// still mandatory. This diagnostic pin is not independent production approval.
const GROTH16_PARAMETERS: Digest = Digest::from_bytes([
    0xe7, 0x1e, 0x66, 0x20, 0xa8, 0x34, 0xf4, 0xd8,
    0xdc, 0x19, 0x98, 0x47, 0x6b, 0x86, 0x5a, 0x9a,
    0x64, 0x37, 0xa1, 0x44, 0x74, 0xf9, 0x44, 0x2c,
    0xf8, 0x66, 0x4f, 0x9e, 0xc2, 0x2a, 0x5e, 0xee,
]);

/// Verify only a Groth16 receipt against an independently pinned program image
/// and exact public statement bytes. This returns no signing/JIT capability.
/// Receipt metadata/version claims are deliberately not used as trust evidence.
/// Typed receipts are internal only. Untrusted bytes must enter the bounded
/// nonrecursive wire adapter below, never a generic Receipt deserializer.
fn verify_public_receipt(
    receipt: &Receipt,
    expected_image: Digest,
    expected_journal: &[u8],
) -> Result<(), &'static str> {
    if expected_image == Digest::ZERO
        || expected_journal.is_empty()
        || expected_journal.len() > 4096
        || receipt.journal.bytes.len() != expected_journal.len()
        || receipt.journal.bytes.as_slice() != expected_journal
        || !matches!(&receipt.inner, InnerReceipt::Groth16(_))
        || receipt.inner.verifier_parameters() != GROTH16_PARAMETERS
        || receipt.seal_size() != 256
    {
        return Err("ZK_PUBLIC_RECEIPT_REJECTED");
    }
    // Full successful-execution/image/journal verification, never integrity-only
    // verification or acceptance of a claimed version/Boolean/receipt digest.
    receipt.verify(expected_image).map_err(|_| "ZK_PUBLIC_RECEIPT_REJECTED")
}

/// Diagnostic wire: IMZ1 | journal length (u16 BE) | seal (256 bytes) |
/// pruned claim digest (32 bytes, eight u32 LE words) | journal (1..4096 bytes).
/// No nested structures, optional fields, metadata, caller trust roots or paths.
/// The independently configured image ID is eight logical little-endian words.
/// Outer transport must reject oversized frames BEFORE buffering. This function
/// performs shape checks before allocating at most 256+4096 public input bytes.
/// It does NOT enforce TEE admission/current state, deadlines or replay itself.
pub fn verify_public_wire(
    wire: &[u8],
    expected_image: [u32; 8],
    expected_journal: &[u8],
) -> Result<(), &'static str> {
    const FIXED: usize = 294;
    if expected_image == [0; 8]
        || expected_journal.is_empty()
        || expected_journal.len() > 4096
        || wire.len() < FIXED + 1
        || wire.len() > FIXED + 4096
        || &wire[..4] != b"IMZ1"
    {
        return Err("ZK_PUBLIC_RECEIPT_REJECTED");
    }
    let length = u16::from_be_bytes([wire[4], wire[5]]) as usize;
    if length != expected_journal.len()
        || wire.len() != FIXED + length
        || &wire[FIXED..] != expected_journal
    {
        return Err("ZK_PUBLIC_RECEIPT_REJECTED");
    }
    let claim: [u8; 32] = wire[262..FIXED]
        .try_into()
        .map_err(|_| "ZK_PUBLIC_RECEIPT_REJECTED")?;
    let inner = InnerReceipt::Groth16(Groth16Receipt::new(
        wire[6..262].to_vec(),
        MaybePruned::Pruned(Digest::from_bytes(claim)),
        GROTH16_PARAMETERS,
    ));
    let receipt = Receipt::new(inner, wire[FIXED..].to_vec());
    let image = Digest::from(expected_image.map(u32::to_le));
    verify_public_receipt(&receipt, image, expected_journal)
}
