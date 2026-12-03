//! I_Mortal unselected, in-process request lifecycle; not durable admission.
use super::{Denied, TimeBounds, has_exact_frame_length, verify_response};
use roughenough_protocol::request::Request;
use roughenough_protocol::tags::ProtocolVersion;
use roughenough_protocol::wire::FromFrame;

pub(crate) const MAX_ELAPSED_MS: u64 = 15_000;

pub(crate) struct PendingRequest {
    public_key: [u8; 32],
    request: Vec<u8>,
    enrolled_context: [u8; 32],
    started_ms: u64,
    consumed: bool,
}

impl PendingRequest {
    /// Only the independently admitted native factory may supply these values.
    /// Context must bind boot/runtime/account/session/policy and the reservation.
    /// An array comparison does not authenticate the context or trusted clock.
    pub(crate) fn new(
        public_key: [u8; 32],
        request: &[u8],
        enrolled_context: [u8; 32],
        started_ms: u64,
    ) -> Result<Self, Denied> {
        if public_key.iter().all(|b| *b == 0)
            || enrolled_context.iter().all(|b| *b == 0)
            || request.is_empty() || request.len() > 4096
            || !has_exact_frame_length(request)
        { return Err(Denied); }
        let parsed = Request::from_frame_bytes(request).map_err(|_| Denied)?;
        if parsed.ver().versions() != [ProtocolVersion::RFC].as_slice() {
            return Err(Denied);
        }
        Ok(Self { public_key, request: request.to_vec(), enrolled_context,
            started_ms, consumed: false })
    }

    fn within_budget(&self, now_ms: u64) -> bool {
        now_ms.checked_sub(self.started_ms)
            .is_some_and(|elapsed| elapsed < MAX_ELAPSED_MS)
    }

    /// One attempt, including failed context/time/signature checks. No retries.
    /// The callback is a protected factory clock port, never an app/model value.
    /// It must independently exclude host fallback and bound suspend/reboot gaps.
    pub(crate) fn complete(
        &mut self,
        mut current_context: impl FnMut() -> Result<[u8; 32], Denied>,
        response: &[u8],
        mut trusted_monotonic_ms: impl FnMut() -> Result<u64, Denied>,
    ) -> Result<TimeBounds, Denied> {
        if self.consumed { return Err(Denied); }
        self.consumed = true;
        if current_context()? != self.enrolled_context { return Err(Denied); }
        let before = trusted_monotonic_ms()?;
        if !self.within_budget(before) { return Err(Denied); }
        let result = verify_response(&self.public_key, &self.request, response)?;
        if current_context()? != self.enrolled_context { return Err(Denied); }
        let after = trusted_monotonic_ms()?;
        if after < before || !self.within_budget(after) { return Err(Denied); }
        Ok(result)
    }
}
