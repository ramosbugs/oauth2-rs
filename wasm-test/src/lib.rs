//! Mock application that uses `oauth2` on `wasm32-unknown-unknown`.
//!
//! `oauth2` intentionally omits `getrandom`'s `wasm_js` feature, so this test crate must enable
//! that feature via a direct dependency on `getrandom`.
//!
//! The dependency is gated behind this crate's own `wasm_js` feature so that CI can check that the
//! WASM build succeeds with it and fails without it.

use oauth2::{CsrfToken, PkceCodeChallenge, PkceCodeVerifier};

/// Exercises the parts of `oauth2` that depend on random number generation.
pub fn generate_secrets() -> (CsrfToken, PkceCodeChallenge, PkceCodeVerifier) {
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    (CsrfToken::new_random(), challenge, verifier)
}
