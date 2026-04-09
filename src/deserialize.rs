//! Proof deserialization.
//!
//! Accepts the compressed 128-byte Groth16 encoding emitted by arkworks'
//! `Proof::serialize_compressed` (2 × G1_compressed (32 B) + 1 × G2_compressed
//! (64 B) = 128 B on BN254). The spec header quotes ~130 bytes; the exact
//! arkworks size is 128, with no length prefix.

use crate::error::VerifyError;
use ark_bn254::Bn254;
use ark_groth16::Proof;
use ark_serialize::CanonicalDeserialize;

pub const COMPRESSED_PROOF_LEN: usize = 128;

pub fn parse_proof(bytes: &[u8]) -> Result<Proof<Bn254>, VerifyError> {
    if bytes.len() != COMPRESSED_PROOF_LEN {
        return Err(VerifyError::MalformedProof);
    }
    Proof::<Bn254>::deserialize_compressed(bytes).map_err(|_| VerifyError::MalformedProof)
}
