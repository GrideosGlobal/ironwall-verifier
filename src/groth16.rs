//! Groth16 pairing check.
//!
//! `e(π_A, π_B) = e(α, β) · e(Σ aᵢ Lᵢ, γ) · e(π_C, δ)`
//!
//! arkworks performs this via `prepare_verifying_key` + `verify_proof`.
//! We pre-prepare the VK once per worker boot so the hot path is only the
//! 3-pairing Miller loop + final exponentiation.

use crate::deserialize::parse_proof;
use crate::error::VerifyError;
use crate::vk::parse_vk;
use ark_bn254::{Bn254, Fr};
use ark_ff::PrimeField;
use ark_groth16::{Groth16, PreparedVerifyingKey};
use ark_serialize::CanonicalDeserialize;
use ark_snark::SNARK;

/// Parse + prepare a VK. Call once at worker boot; hand the prepared key to
/// [`verify`] on every request.
pub fn prepare_vk(vk_bytes: &[u8]) -> Result<PreparedVerifyingKey<Bn254>, VerifyError> {
    let vk = parse_vk(vk_bytes)?;
    Ok(Groth16::<Bn254>::process_vk(&vk).map_err(|_| VerifyError::MalformedVk)?)
}

/// Verify a single Groth16 proof against a prepared VK.
///
/// `public_inputs_bytes`: concatenation of little-endian BN254 `Fr` scalars,
/// 32 bytes each. For Ironwall Gate 2 the expected layout is
/// `[nonce (32) || timestamp (32) || attestation_hash (32)]` = 96 bytes.
/// Anti-replay and timestamp windowing are the caller's responsibility.
pub fn verify(
    pvk: &PreparedVerifyingKey<Bn254>,
    proof_bytes: &[u8],
    public_inputs_bytes: &[u8],
) -> Result<(), VerifyError> {
    if public_inputs_bytes.len() % 32 != 0 {
        return Err(VerifyError::PublicInputMismatch);
    }
    let n_inputs = public_inputs_bytes.len() / 32;

    // Each public input is a BN254 scalar field element (Fr), little-endian.
    let mut inputs: alloc::vec::Vec<Fr> = alloc::vec::Vec::with_capacity(n_inputs);
    for chunk in public_inputs_bytes.chunks_exact(32) {
        let fr = Fr::deserialize_compressed(chunk)
            .or_else(|_| Fr::deserialize_uncompressed(chunk))
            .or_else(|_| {
                // Fallback: interpret as canonical little-endian integer.
                Ok::<_, ark_serialize::SerializationError>(Fr::from_le_bytes_mod_order(chunk))
            })
            .map_err(|_| VerifyError::PublicInputMismatch)?;
        inputs.push(fr);
    }

    let proof = parse_proof(proof_bytes)?;

    let ok = Groth16::<Bn254>::verify_proof(pvk, &proof, &inputs)
        .map_err(|_| VerifyError::PairingFailed)?;
    if ok {
        Ok(())
    } else {
        Err(VerifyError::PairingFailed)
    }
}
