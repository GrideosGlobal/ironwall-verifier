//! Native test harness: generates real Groth16 proofs via arkworks and
//! round-trips them through the `ironwall-verifier` public API.
//!
//! Circuit: `x² = y` where `y` is a public input. Three bytes of private
//! padding (nonce, timestamp, attestation_hash stand-ins) are exposed as
//! additional public inputs so the layout matches Gate 2.

use ark_bn254::{Bn254, Fr};
use ark_ff::UniformRand;
use ark_groth16::Groth16;
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::rand::{rngs::StdRng, SeedableRng};

use ironwall_verifier::{groth16::prepare_vk, verify, VerifyError};

/// Circuit: prove knowledge of `x` such that `x² = y`, with three additional
/// public inputs `(nonce, timestamp, attestation_hash)` bound into the
/// instance but not constrained (forces the verifier to accept them
/// positionally, mirroring the Gate 2 layout).
#[derive(Clone)]
struct DemoCircuit {
    x: Option<Fr>,
    y: Option<Fr>,
    nonce: Option<Fr>,
    timestamp: Option<Fr>,
    attestation_hash: Option<Fr>,
}

impl ConstraintSynthesizer<Fr> for DemoCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        // Public inputs MUST be registered in the wire order expected by
        // `ironwall-worker`: [nonce, timestamp, attestation_hash, y].
        let _nonce = cs.new_input_variable(|| self.nonce.ok_or(SynthesisError::AssignmentMissing))?;
        let _ts = cs.new_input_variable(|| self.timestamp.ok_or(SynthesisError::AssignmentMissing))?;
        let _att = cs.new_input_variable(|| self.attestation_hash.ok_or(SynthesisError::AssignmentMissing))?;
        let y = cs.new_input_variable(|| self.y.ok_or(SynthesisError::AssignmentMissing))?;
        let x = cs.new_witness_variable(|| self.x.ok_or(SynthesisError::AssignmentMissing))?;
        // Enforce x * x = y
        cs.enforce_constraint(lc!() + x, lc!() + x, lc!() + y)?;
        // Touch the other inputs so they aren't optimized out.
        cs.enforce_constraint(lc!() + _nonce, lc!() + Variable::One, lc!() + _nonce)?;
        cs.enforce_constraint(lc!() + _ts, lc!() + Variable::One, lc!() + _ts)?;
        cs.enforce_constraint(lc!() + _att, lc!() + Variable::One, lc!() + _att)?;
        Ok(())
    }
}

fn setup_and_prove(seed: u64, x_val: u64) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut rng = StdRng::seed_from_u64(seed);
    let empty = DemoCircuit { x: None, y: None, nonce: None, timestamp: None, attestation_hash: None };
    let (pk, vk) = Groth16::<Bn254>::circuit_specific_setup(empty, &mut rng).unwrap();

    let x = Fr::from(x_val);
    let y = x * x;
    let nonce = Fr::rand(&mut rng);
    let timestamp = Fr::from(1_744_070_400u64);
    let attestation_hash = Fr::rand(&mut rng);

    let circuit = DemoCircuit {
        x: Some(x),
        y: Some(y),
        nonce: Some(nonce),
        timestamp: Some(timestamp),
        attestation_hash: Some(attestation_hash),
    };
    let proof = Groth16::<Bn254>::prove(&pk, circuit, &mut rng).unwrap();

    let mut vk_bytes = Vec::new();
    vk.serialize_compressed(&mut vk_bytes).unwrap();
    let mut proof_bytes = Vec::new();
    proof.serialize_compressed(&mut proof_bytes).unwrap();

    // Public inputs, positionally: [nonce, timestamp, attestation_hash, y]
    let mut public = Vec::with_capacity(32 * 4);
    for fr in [nonce, timestamp, attestation_hash, y] {
        let mut buf = Vec::new();
        fr.serialize_compressed(&mut buf).unwrap();
        assert_eq!(buf.len(), 32);
        public.extend_from_slice(&buf);
    }
    (vk_bytes, proof_bytes, public)
}

#[test]
fn proof_size_matches_spec() {
    let (_vk, proof, _pub) = setup_and_prove(1, 7);
    assert_eq!(proof.len(), ironwall_verifier::deserialize::COMPRESSED_PROOF_LEN);
}

#[test]
fn valid_proof_verifies() {
    let (vk, proof, public) = setup_and_prove(1, 7);
    let pvk = prepare_vk(&vk).unwrap();
    verify(&pvk, &proof, &public).expect("valid proof should verify");
}

#[test]
fn flipped_byte_fails() {
    let (vk, mut proof, public) = setup_and_prove(2, 11);
    let pvk = prepare_vk(&vk).unwrap();
    // Flip a byte inside π_B (bytes 64..128) so point still decompresses
    // to *something*; this exercises the pairing failure path, not the
    // parse failure path.
    proof[64] ^= 0x01;
    let err = verify(&pvk, &proof, &public).unwrap_err();
    assert!(matches!(err, VerifyError::PairingFailed | VerifyError::MalformedProof));
}

#[test]
fn wrong_public_input_fails() {
    let (vk, proof, mut public) = setup_and_prove(3, 5);
    let pvk = prepare_vk(&vk).unwrap();
    // Corrupt `y` (now at offset 96..128) — proof no longer satisfies x² = y
    public[96] ^= 0x01;
    let err = verify(&pvk, &proof, &public).unwrap_err();
    assert!(matches!(err, VerifyError::PairingFailed | VerifyError::PublicInputMismatch));
}

#[test]
fn public_input_length_rejected() {
    let (vk, proof, _public) = setup_and_prove(4, 3);
    let pvk = prepare_vk(&vk).unwrap();
    let bad_inputs = vec![0u8; 31]; // not a multiple of 32
    let err = verify(&pvk, &proof, &bad_inputs).unwrap_err();
    assert_eq!(err, VerifyError::PublicInputMismatch);
}

#[test]
fn malformed_proof_length_rejected() {
    let (vk, _proof, public) = setup_and_prove(5, 9);
    let pvk = prepare_vk(&vk).unwrap();
    let err = verify(&pvk, &[0u8; 127], &public).unwrap_err();
    assert_eq!(err, VerifyError::MalformedProof);
}

/// Run with: `cargo test print_vk -- --nocapture --ignored`
/// Emits a base64 VK suitable for pasting into `wrangler.toml` under
/// `IRONWALL_VK_B64`. Uses a fixed RNG seed so the VK is reproducible for
/// dev environments; do NOT use this VK in production.
#[test]
#[ignore]
fn print_vk() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let (vk, _proof, _public) = setup_and_prove(0xDEADBEEF_CAFEBABE, 42);
    println!("IRONWALL_VK_B64=\"{}\"", STANDARD.encode(&vk));
    println!("vk_len_bytes={}", vk.len());
}

/// Native verification benchmark. Measures median of N iterations of
/// `verify(...)` against a pre-prepared VK on the demo circuit.
///
/// Rule of thumb for wasm32 overhead vs. native x86_64 on BN254 pairing-heavy
/// workloads: 2–3x slower. A 2ms native measurement implies ~4–6ms in the
/// Cloudflare Workers V8 isolate, within the 50ms CPU budget.
///
/// Run with: `cargo test --release bench_native_verify -- --nocapture --ignored`
#[test]
#[ignore]
fn bench_native_verify() {
    use std::time::Instant;
    let (vk, proof, public) = setup_and_prove(7, 17);
    let pvk = prepare_vk(&vk).unwrap();
    // Warmup
    for _ in 0..16 {
        verify(&pvk, &proof, &public).unwrap();
    }
    const N: usize = 200;
    let mut samples = Vec::with_capacity(N);
    for _ in 0..N {
        let t = Instant::now();
        verify(&pvk, &proof, &public).unwrap();
        samples.push(t.elapsed().as_micros() as u64);
    }
    samples.sort_unstable();
    let min = samples[0];
    let median = samples[N / 2];
    let p99 = samples[(N * 99) / 100];
    let max = samples[N - 1];
    println!("native verify us: min={min} median={median} p99={p99} max={max}");
    // Wasm estimate = native median * 2.5
    println!("wasm32 estimate us: ~{} (median * 2.5)", median * 5 / 2);
}
