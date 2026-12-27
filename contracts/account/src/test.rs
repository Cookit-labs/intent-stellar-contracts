extern crate std;

mod keys;
mod limits;
mod sessions;

use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger as _},
    token::{StellarAssetClient, TokenClient},
    vec,
    xdr::{
        Hash as XdrHash, HashIdPreimage, HashIdPreimageSorobanAuthorization, InvokeContractArgs,
        Limits, ScVal, SorobanAddressCredentials, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials, ToXdr,
        WriteXdr,
    },
    Address, Bytes, BytesN, Env, IntoVal, Map, TryFromVal, Val, Vec,
};
use std::{cell::Cell, format, string::String};
use stellar_accounts::{
    smart_account::{AuthDigestPreimage, AuthPayload, Signer},
    verifiers::{utils::base64_url_encode, webauthn::WebAuthnSigData},
};

use crate::{
    AccountError, AssetLimit, IntentAccount, IntentAccountClient, MainKey, RecoveryKey,
    MAX_RECOVERY_KEYS, RECOVERY_DELAY,
};
use intent_phone_verifier::PhoneVerifier;
use intent_session_verifier::SessionVerifier;
use intent_webauthn_verifier::WebauthnVerifier;

const START: u64 = 1_800_000_000;
const DAILY: i128 = 500;
const DAY: u64 = 24 * 60 * 60;
const FLAGS_PRESENT_AND_VERIFIED: u8 = 0x05;

struct Passkey(SigningKey);

impl Passkey {
    fn new(seed: u8) -> Self {
        Self(SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    fn public(&self, e: &Env) -> BytesN<65> {
        let point = self.0.verifying_key().to_encoded_point(false);
        BytesN::from_array(e, point.as_bytes().try_into().unwrap())
    }

    fn assertion(&self, e: &Env, challenge: &[u8; 32], flags: u8) -> WebAuthnSigData {
        let mut encoded = [0u8; 43];
        base64_url_encode(&mut encoded, challenge);
        let client_data = Bytes::from_slice(
            e,
            format!(
                r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://runintent.xyz","crossOrigin":false}}"#,
                core::str::from_utf8(&encoded).unwrap()
            )
            .as_bytes(),
        );
        let mut auth = [0u8; 37];
        auth[32] = flags;
        let authenticator_data = Bytes::from_array(e, &auth);

        let mut message = authenticator_data.clone();
        message.append(&e.crypto().sha256(&client_data).to_bytes().into());
        let digest = e.crypto().sha256(&message).to_array();
        let signature: Signature = self.0.sign_prehash(&digest).unwrap();
        let signature = signature.normalize_s().unwrap_or(signature);
        WebAuthnSigData {
            signature: BytesN::from_array(e, &signature.to_bytes().into()),
            authenticator_data,
            client_data,
        }
    }
}

/// How a test bends an otherwise valid signature.
#[derive(Clone, Copy, PartialEq)]
enum Tamper {
    Nothing,
    Challenge,
    ClientData,
    NoFaceOrFingerprint,
}

struct Setup {
    e: Env,
    account: Address,
    verifier: Address,
    phone_verifier: Address,
    session_verifier: Address,
    main: Passkey,
    token: Address,
    nonce: Cell<i64>,
}

fn daily_limit(asset: &Address) -> AssetLimit {
    AssetLimit {
        asset: asset.clone(),
        daily: DAILY,
        per_payment: DAILY,
    }
}

impl Setup {
    fn new() -> Self {
        let e = Env::default();
        e.ledger().set_timestamp(START);
        let main = Passkey::new(1);
        let verifier = e.register(WebauthnVerifier, ());
        let phone_verifier = e.register(PhoneVerifier, ());
        let session_verifier = e.register(SessionVerifier, ());
        let token = e
            .register_stellar_asset_contract_v2(Address::generate(&e))
            .address();
        let account = e.register(
            IntentAccount,
            (
                verifier.clone(),
                phone_verifier.clone(),
                session_verifier.clone(),
                main.public(&e),
                vec![&e, daily_limit(&token)],
            ),
        );
        e.mock_all_auths();
        StellarAssetClient::new(&e, &token).mint(&account, &1_000);
        e.set_auths(&[]);
        Self {
            e,
            account,
            verifier,
            phone_verifier,
            session_verifier,
            main,
            token,
            nonce: Cell::new(1),
        }
    }

    fn client(&self) -> IntentAccountClient<'_> {
        IntentAccountClient::new(&self.e, &self.account)
    }

    fn balance(&self) -> i128 {
        TokenClient::new(&self.e, &self.token).balance(&self.account)
    }

    fn invocation(
        &self,
        contract: &Address,
        function: &str,
        args: &Vec<Val>,
        inside: std::vec::Vec<SorobanAuthorizedInvocation>,
    ) -> SorobanAuthorizedInvocation {
        let args: std::vec::Vec<ScVal> = args
            .iter()
            .map(|v| ScVal::try_from_val(&self.e, &v).unwrap())
            .collect();
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: contract.into(),
                function_name: function.try_into().unwrap(),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: inside.try_into().unwrap(),
        }
    }

    /// Authorizes `root_invocation` for the account. `prove` turns the digest
    /// to be signed into a signer and its signature.
    fn authorize(
        &self,
        root_invocation: SorobanAuthorizedInvocation,
        rule_ids: &[u32],
        prove: impl FnOnce([u8; 32]) -> (Signer, Bytes),
    ) -> SorobanAuthorizationEntry {
        self.authorize_all(root_invocation, rule_ids, |preimage| {
            std::vec![prove(preimage.digest(&self.e).to_array())]
        })
    }

    fn authorize_all(
        &self,
        root_invocation: SorobanAuthorizedInvocation,
        rule_ids: &[u32],
        prove: impl FnOnce(&AuthDigestPreimage) -> std::vec::Vec<(Signer, Bytes)>,
    ) -> SorobanAuthorizationEntry {
        let e = &self.e;
        let nonce = self.nonce.replace(self.nonce.get() + 1);
        let expiration = e.ledger().sequence() + 100;
        let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
            network_id: XdrHash(e.ledger().network_id().to_array()),
            nonce,
            signature_expiration_ledger: expiration,
            invocation: root_invocation.clone(),
        })
        .to_xdr(Limits::none())
        .unwrap();
        let payload = e
            .crypto()
            .sha256(&Bytes::from_slice(e, &preimage))
            .to_bytes();
        let context_rule_ids = Vec::from_slice(e, rule_ids);
        let preimage = AuthDigestPreimage {
            account: self.account.clone(),
            signature_payload: payload,
            context_rule_ids: context_rule_ids.clone(),
        };
        let mut signers = Map::new(e);
        for (signer, proof) in prove(&preimage) {
            signers.set(signer, proof);
        }
        let signature: Val = AuthPayload {
            signers,
            context_rule_ids,
        }
        .into_val(e);
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: (&self.account).into(),
                nonce,
                signature_expiration_ledger: expiration,
                signature: ScVal::try_from_val(e, &signature).unwrap(),
            }),
            root_invocation,
        }
    }

    fn entry(
        &self,
        by: &Passkey,
        rule_id: u32,
        contract: &Address,
        function: &str,
        args: Vec<Val>,
        tamper: Tamper,
    ) -> SorobanAuthorizationEntry {
        let e = &self.e;
        let root = self.invocation(contract, function, &args, std::vec![]);
        self.authorize(root, &[rule_id], |mut challenge| {
            if tamper == Tamper::Challenge {
                challenge[0] ^= 1;
            }
            let flags = match tamper {
                Tamper::NoFaceOrFingerprint => 0x01,
                _ => FLAGS_PRESENT_AND_VERIFIED,
            };
            let mut sig = by.assertion(e, &challenge, flags);
            if tamper == Tamper::ClientData {
                let json = String::from_utf8(sig.client_data.iter().collect()).unwrap();
                let json = json.replace("runintent.xyz", "runlntent.xyz");
                sig.client_data = Bytes::from_slice(e, json.as_bytes());
            }
            let signer = Signer::External(self.verifier.clone(), by.public(e).into());
            (signer, sig.to_xdr(e))
        })
    }

    fn prove(&self, by: &Passkey, digest: [u8; 32]) -> (Signer, Bytes) {
        let sig = by.assertion(&self.e, &digest, FLAGS_PRESENT_AND_VERIFIED);
        let signer = Signer::External(self.verifier.clone(), by.public(&self.e).into());
        (signer, sig.to_xdr(&self.e))
    }

    fn sign(&self, by: &Passkey, function: &str, args: Vec<Val>) {
        let entry = self.entry(by, 0, &self.account, function, args, Tamper::Nothing);
        self.e.set_auths(&[entry]);
    }

    fn transfer_args(&self, to: &Address, amount: i128) -> Vec<Val> {
        (self.account.clone(), to.clone(), amount).into_val(&self.e)
    }

    /// Sends 100 from the account, authorised by `by`. True if it went through.
    fn spend(&self, by: &Passkey, tamper: Tamper) -> bool {
        self.spend_as(by, 0, tamper)
    }

    fn spend_as(&self, by: &Passkey, rule_id: u32, tamper: Tamper) -> bool {
        let to = Address::generate(&self.e);
        let before = self.balance();
        let args = self.transfer_args(&to, 100);
        let entry = self.entry(by, rule_id, &self.token, "transfer", args, tamper);
        self.e.set_auths(&[entry]);
        let sent = TokenClient::new(&self.e, &self.token)
            .try_transfer(&self.account, &to, &100)
            .is_ok();
        assert_eq!(self.balance(), if sent { before - 100 } else { before });
        sent
    }

    fn wait(&self, seconds: u64) {
        let now = self.e.ledger().timestamp();
        self.e.ledger().set_timestamp(now + seconds);
    }

    fn event_names(&self) -> std::vec::Vec<String> {
        self.e
            .events()
            .all()
            .filter_by_contract(&self.account)
            .events()
            .iter()
            .filter_map(|event| {
                let soroban_sdk::xdr::ContractEventBody::V0(body) = &event.body;
                match body.topics.first() {
                    Some(ScVal::Symbol(name)) => Some(name.to_utf8_string_lossy()),
                    _ => None,
                }
            })
            .collect()
    }
}

// Spending

#[test]
fn the_main_passkey_can_spend() {
    let s = Setup::new();
    assert!(s.spend(&s.main, Tamper::Nothing));
    assert_eq!(s.balance(), 900);
}

#[test]
fn an_unknown_passkey_cannot_spend() {
    let s = Setup::new();
    assert!(!s.spend(&Passkey::new(9), Tamper::Nothing));
}

#[test]
fn a_signature_for_another_challenge_is_refused() {
    let s = Setup::new();
    assert!(!s.spend(&s.main, Tamper::Challenge));
}

#[test]
fn tampered_client_data_is_refused() {
    let s = Setup::new();
    assert!(!s.spend(&s.main, Tamper::ClientData));
}

#[test]
fn a_passkey_used_without_face_or_fingerprint_is_refused() {
    let s = Setup::new();
    assert!(!s.spend(&s.main, Tamper::NoFaceOrFingerprint));
}

#[test]
fn a_signature_cannot_be_replayed() {
    let s = Setup::new();
    let to = Address::generate(&s.e);
    let args = s.transfer_args(&to, 100);
    let entry = s.entry(&s.main, 0, &s.token, "transfer", args, Tamper::Nothing);
    let token = TokenClient::new(&s.e, &s.token);

    s.e.set_auths(core::slice::from_ref(&entry));
    token.transfer(&s.account, &to, &100);
    s.e.set_auths(&[entry]);
    assert!(token.try_transfer(&s.account, &to, &100).is_err());
    assert_eq!(s.balance(), 900);
}

#[test]
fn a_signature_for_one_amount_cannot_send_another() {
    let s = Setup::new();
    let to = Address::generate(&s.e);
    let args = s.transfer_args(&to, 100);
    let entry = s.entry(&s.main, 0, &s.token, "transfer", args, Tamper::Nothing);
    s.e.set_auths(&[entry]);
    let token = TokenClient::new(&s.e, &s.token);
    assert!(token.try_transfer(&s.account, &to, &900).is_err());
    assert_eq!(s.balance(), 1_000);
}

#[test]
fn a_signature_for_one_account_cannot_spend_from_another_with_the_same_passkey() {
    let s = Setup::new();
    let other = s.e.register(
        IntentAccount,
        (
            s.verifier.clone(),
            s.phone_verifier.clone(),
            s.session_verifier.clone(),
            s.main.public(&s.e),
            vec![&s.e, daily_limit(&s.token)],
        ),
    );
    s.e.mock_all_auths();
    StellarAssetClient::new(&s.e, &s.token).mint(&other, &1_000);

    let to = Address::generate(&s.e);
    let args: Vec<Val> = (other.clone(), to.clone(), 100i128).into_val(&s.e);
    let mut entry = s.entry(&s.main, 0, &s.token, "transfer", args, Tamper::Nothing);
    if let SorobanCredentials::Address(credentials) = &mut entry.credentials {
        credentials.address = (&other).into();
    }
    s.e.set_auths(&[entry]);
    let token = TokenClient::new(&s.e, &s.token);
    assert!(token.try_transfer(&other, &to, &100).is_err());
    assert_eq!(token.balance(&other), 1_000);
}
