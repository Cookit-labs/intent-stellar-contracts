#![no_std]
//! Checks passkey signatures for every Intent smart account.
//!
//! One deployment serves all accounts. It holds no state and has no admin, so
//! nobody can change how signatures are checked after it is deployed. The
//! verification itself is OpenZeppelin's.

use soroban_sdk::{contract, contractimpl, xdr::FromXdr, Bytes, BytesN, Env, Vec};
use stellar_accounts::verifiers::{
    webauthn::{self, WebAuthnSigData},
    Verifier,
};

#[contract]
pub struct WebauthnVerifier;

#[contractimpl]
impl Verifier for WebauthnVerifier {
    /// Uncompressed P-256 public key: `0x04 || X || Y`.
    type KeyData = BytesN<65>;
    /// XDR-encoded [`WebAuthnSigData`].
    type SigData = Bytes;

    fn verify(e: &Env, hash: Bytes, key_data: BytesN<65>, sig_data: Bytes) -> bool {
        match WebAuthnSigData::from_xdr(e, &sig_data) {
            Ok(sig) => webauthn::verify(e, &hash, &key_data, &sig),
            Err(_) => false,
        }
    }

    fn canonicalize_key(_e: &Env, key_data: BytesN<65>) -> Bytes {
        key_data.into()
    }

    fn batch_canonicalize_key(e: &Env, keys_data: Vec<BytesN<65>>) -> Vec<Bytes> {
        Vec::from_iter(e, keys_data.iter().map(Bytes::from))
    }
}
