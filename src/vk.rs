//! Verification key management.
//!
//! For MVP the VK is loaded at worker boot from an environment variable
//! (base64 or hex of `ark-serialize` compressed bytes). A `const` placeholder
//! is kept here so that callers can default to an embedded VK if the worker
//! wants to skip the env round-trip.
//!
//! Generate a real VK with the native test harness (`cargo test --features
//! test-harness`), which runs a Groth16 trusted setup on the `x² = y`
//! demo circuit and prints the compressed VK bytes.

use crate::error::VerifyError;
use ark_bn254::Bn254;
use ark_groth16::VerifyingKey;
use ark_serialize::CanonicalDeserialize;

/// Placeholder until `ironwall-worker` loads the real VK from env at boot.
/// Keeping this empty forces the worker to fail closed if env loading
/// silently drops the variable.
pub const EMBEDDED_VK_BYTES: &[u8] = &[];

/// Parse a compressed Groth16 VK produced by `ark-serialize`'s
/// `serialize_compressed` writer.
pub fn parse_vk(bytes: &[u8]) -> Result<VerifyingKey<Bn254>, VerifyError> {
    VerifyingKey::<Bn254>::deserialize_compressed(bytes).map_err(|_| VerifyError::MalformedVk)
}
