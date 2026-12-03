//! I_Mortal UNSELECTED public response verifier; not a clock or authority.
#![forbid(unsafe_code)]

// I_Mortal: applies equally to every native target and browser/WASM.
// Dependency/tool execution is a separate, still-unaccepted build boundary.
compile_error!("I_Mortal_PREBUILD_SECURITY_DENIED");

mod lifecycle;

use roughenough_client::validation::{ResponseValidator, check_vers_contains_ver};
use roughenough_protocol::request::Request;
use roughenough_protocol::tags::{ProtocolVersion, PublicKey};
use roughenough_protocol::wire::FromFrame;

pub(crate) struct TimeBounds {
    pub(crate) lower_epoch_seconds: u64,
    pub(crate) upper_epoch_seconds: u64,
}

pub(crate) struct Denied;

// The upstream parser bounds parsing to the declared frame but permits trailing
// bytes. This boundary accepts exactly one complete frame, with no suffix.
fn has_exact_frame_length(bytes: &[u8]) -> bool {
    let Some(encoded) = bytes.get(8..12) else { return false; };
    let declared = u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
    usize::try_from(declared).ok() == bytes.len().checked_sub(12)
}

/// Private native factory must supply independently admitted PUBLIC server key
/// and exact owned sent request. Caller-supplied bytes are never admission.
/// No FFI/public app entry, socket, file, reporting, credential or clock setting.
pub(crate) fn verify_response(
    admitted_server_public_key: &[u8; 32],
    owned_request: &[u8],
    response_bytes: &[u8],
) -> Result<TimeBounds, Denied> {
    if admitted_server_public_key.iter().all(|byte| *byte == 0)
        || owned_request.is_empty() || owned_request.len() > 4096
        || response_bytes.is_empty() || response_bytes.len() > 65536
        || !has_exact_frame_length(owned_request)
        || !has_exact_frame_length(response_bytes)
    {
        return Err(Denied);
    }
    let request = Request::from_frame_bytes(owned_request).map_err(|_| Denied)?;
    if request.ver().versions() != [ProtocolVersion::RFC].as_slice() {
        return Err(Denied);
    }
    let public_key = PublicKey::try_from(admitted_server_public_key.as_slice()).map_err(|_| Denied)?;
    // Some is mandatory: None/default only checks response self-consistency.
    let response = ResponseValidator::new(Some(public_key))
        .validate(owned_request, response_bytes).map_err(|_| Denied)?;
    if *response.srep().ver() != ProtocolVersion::RFC {
        return Err(Denied);
    }
    check_vers_contains_ver(&response).map_err(|_| Denied)?;
    let midpoint = response.srep().midp();
    let radius = u64::from(response.srep().radi());
    let lower = midpoint.checked_sub(radius).ok_or(Denied)?;
    let upper = midpoint.checked_add(radius).ok_or(Denied)?;
    if upper > i64::MAX as u64 {
        return Err(Denied);
    }
    Ok(TimeBounds { lower_epoch_seconds: lower, upper_epoch_seconds: upper })
}
