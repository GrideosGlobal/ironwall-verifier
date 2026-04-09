/// Compact error surface. Never leak which pairing check failed; the edge
/// response is binary (accept / Cryptographic Guillotine), so the caller only
/// needs a pass/fail plus a coarse reason for logging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Proof bytes were not a valid length or point encoding.
    MalformedProof,
    /// Verification key bytes were not a valid encoding.
    MalformedVk,
    /// Public input count did not match VK.
    PublicInputMismatch,
    /// Pairing equality failed (i.e. proof does not satisfy the circuit).
    PairingFailed,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            VerifyError::MalformedProof => "malformed proof",
            VerifyError::MalformedVk => "malformed vk",
            VerifyError::PublicInputMismatch => "public input mismatch",
            VerifyError::PairingFailed => "pairing failed",
        })
    }
}
