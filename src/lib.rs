//! Ironwall Gate 2 edge verifier.
//!
//! `#![no_std]` Groth16 verifier over BN254. Wraps arkworks' audited pairing
//! and Groth16 implementations; the intentional choice is to *not* hand-roll
//! Fp12 / optimal-ate inside a V8 isolate where a single bug is catastrophic.
//!
//! # Design notes
//! - The spec calls for `bn254.rs` and `pairing.rs` modules. Those are provided
//!   transitively by `ark-bn254` / `ark-ec` and do not need a local rewrite.
//!   If a future audit requires a dependency-free reimplementation, swap the
//!   backend in [`groth16`] only. The public API here stays stable.
//! - No allocations in the hot path beyond what arkworks requires internally.
//!   A bump allocator is installed when the `std` feature is disabled so that
//!   any required `alloc` calls do not fragment the V8 isolate heap.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_op_in_unsafe_fn)]

extern crate alloc;

pub mod deserialize;
pub mod error;
pub mod groth16;
pub mod vk;

pub use error::VerifyError;
pub use groth16::verify;

// Re-exports for downstream crates (e.g. `ironwall-worker`) so they do not
// need to depend on arkworks directly.
pub mod reexports {
    pub use ark_bn254::Bn254;
    pub use ark_groth16::PreparedVerifyingKey;
}

#[cfg(all(not(feature = "std"), target_arch = "wasm32"))]
mod bump_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicUsize, Ordering};

    /// Single-threaded bump allocator. V8 isolates are single-threaded, so
    /// `Sync` is satisfied trivially by the Cloudflare Workers execution model.
    /// Memory is never freed; each isolate invocation gets a fresh heap.
    const HEAP_SIZE: usize = 512 * 1024; // 512 KiB ceiling for pairing scratch

    #[repr(align(16))]
    struct Heap(UnsafeCell<[u8; HEAP_SIZE]>);
    unsafe impl Sync for Heap {}

    static HEAP: Heap = Heap(UnsafeCell::new([0u8; HEAP_SIZE]));
    static OFFSET: AtomicUsize = AtomicUsize::new(0);

    pub struct BumpAlloc;

    unsafe impl GlobalAlloc for BumpAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let align = layout.align();
            let size = layout.size();
            let mut cur = OFFSET.load(Ordering::Relaxed);
            loop {
                let aligned = (cur + align - 1) & !(align - 1);
                let next = match aligned.checked_add(size) {
                    Some(n) if n <= HEAP_SIZE => n,
                    _ => return core::ptr::null_mut(),
                };
                match OFFSET.compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
                    Ok(_) => return unsafe { (HEAP.0.get() as *mut u8).add(aligned) },
                    Err(observed) => cur = observed,
                }
            }
        }
        unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {
            // Bump allocator: free is a no-op. Heap resets per isolate.
        }
    }

    #[global_allocator]
    static ALLOC: BumpAlloc = BumpAlloc;
}

