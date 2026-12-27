#![no_std]
//! Checks signatures from the key inside a phone's secure chip, for every
//! Intent smart account.
//!
//! One deployment serves all accounts. It holds no state and has no admin. The
//! chip hashes what it is given before signing, so the check does the same.

use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env, Vec};
use stellar_accounts::verifiers::Verifier;

#[contract]
pub struct PhoneVerifier;

#[contractimpl]
impl Verifier for PhoneVerifier {
    /// Uncompressed P-256 public key: `0x04 || X || Y`.
    type KeyData = BytesN<65>;
    /// `r || s`, with a low `s`.
    type SigData = BytesN<64>;

    /// Traps, rather than returning false, on a signature that doesn't match.
    fn verify(e: &Env, hash: Bytes, key_data: BytesN<65>, sig_data: BytesN<64>) -> bool {
        let digest = e.crypto().sha256(&hash);
        e.crypto().secp256r1_verify(&key_data, &digest, &sig_data);
        true
    }

    fn canonicalize_key(_e: &Env, key_data: BytesN<65>) -> Bytes {
        key_data.into()
    }

    fn batch_canonicalize_key(e: &Env, keys_data: Vec<BytesN<65>>) -> Vec<Bytes> {
        Vec::from_iter(e, keys_data.iter().map(Bytes::from))
    }
}
