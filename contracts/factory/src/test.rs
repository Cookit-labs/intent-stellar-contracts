extern crate std;

use intent_account::{IntentAccountClient, LimitInfo, RecoveryKey};
use intent_phone_verifier::PhoneVerifier;
use intent_session_verifier::SessionVerifier;
use intent_webauthn_verifier::WebauthnVerifier;
use soroban_sdk::{
    testutils::{Address as _, Events as _, Ledger as _},
    token::{StellarAssetClient, TokenClient},
    vec, Address, Bytes, BytesN, Env,
};
use std::{format, path::PathBuf, string::String, vec::Vec};

use crate::{AssetLimit, FactoryError, IntentFactory, IntentFactoryClient};

/// Addresses computed off-chain by `scripts/passkey/address.mjs`.
const VECTORS: &str = include_str!("address_vectors.txt");

/// The factory deploys real wasm, so these tests need it built first.
fn account_wasm() -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/wasm32v1-none/release/intent_account.wasm");
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}. Run `stellar contract build` first",
            path.display()
        )
    })
}

struct Setup {
    e: Env,
    verifier: Address,
    phone_verifier: Address,
    session_verifier: Address,
    limit: AssetLimit,
    account_wasm: BytesN<32>,
    factory: Address,
}

impl Setup {
    fn new() -> Self {
        let e = Env::default();
        let factory = Address::generate(&e);
        Self::at(e, factory)
    }

    fn at(e: Env, factory: Address) -> Self {
        let verifier = e.register(WebauthnVerifier, ());
        let phone_verifier = e.register(PhoneVerifier, ());
        let session_verifier = e.register(SessionVerifier, ());
        let limit = AssetLimit {
            asset: Address::generate(&e),
            daily: 500,
            per_payment: 200,
        };
        let wasm = Bytes::from_slice(&e, &account_wasm());
        let account_wasm = e.deployer().upload_contract_wasm(wasm);
        e.register_at(
            &factory,
            IntentFactory,
            (
                account_wasm.clone(),
                verifier.clone(),
                phone_verifier.clone(),
                session_verifier.clone(),
                vec![&e, limit.clone()],
            ),
        );
        Self {
            e,
            verifier,
            phone_verifier,
            session_verifier,
            limit,
            account_wasm,
            factory,
        }
    }

    fn client(&self) -> IntentFactoryClient<'_> {
        IntentFactoryClient::new(&self.e, &self.factory)
    }

    fn key(&self, seed: u8) -> BytesN<65> {
        let mut key = [seed; 65];
        key[0] = 0x04;
        BytesN::from_array(&self.e, &key)
    }

    fn salt(&self, seed: u8) -> BytesN<32> {
        BytesN::from_array(&self.e, &[seed; 32])
    }
}

fn hex<const N: usize>(e: &Env, text: &str) -> BytesN<N> {
    assert_eq!(text.len(), N * 2);
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap();
    }
    BytesN::from_array(e, &out)
}

#[test]
fn an_account_is_deployed_at_its_predicted_address() {
    let s = Setup::new();
    let predicted = s.client().predict_address(&s.key(1), &s.salt(0));
    assert!(!predicted.exists());
    assert_eq!(s.client().deploy(&s.key(1), &s.salt(0)), predicted);
    assert!(predicted.exists());
}

#[test]
fn a_deployed_account_belongs_only_to_its_passkey() {
    let s = Setup::new();
    let account = s.client().deploy(&s.key(1), &s.salt(0));
    let keys = IntentAccountClient::new(&s.e, &account).keys();
    assert_eq!(keys.cloud, s.key(1));
    assert_eq!(keys.phone, None);
    assert_eq!(keys.recovery.len(), 0);
}

#[test]
fn a_deployed_account_starts_with_the_factorys_limits() {
    let s = Setup::new();
    let account = s.client().deploy(&s.key(1), &s.salt(0));
    let limit = IntentAccountClient::new(&s.e, &account).limit(&s.limit.asset);
    assert_eq!(
        limit,
        Some(LimitInfo {
            daily: 500,
            per_payment: 200,
            spent: 0
        })
    );
}

/// Its accounts could never open, and money may already be at their addresses.
#[test]
fn a_factory_with_limits_its_accounts_would_refuse_is_never_created() {
    let s = Setup::new();
    for (daily, per_payment) in [(100, 101), (-1, -1)] {
        let limit = AssetLimit {
            daily,
            per_payment,
            ..s.limit.clone()
        };
        let args = (
            s.account_wasm.clone(),
            s.verifier.clone(),
            s.phone_verifier.clone(),
            s.session_verifier.clone(),
            vec![&s.e, limit],
        );
        let created = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.e.register(IntentFactory, args)
        }));
        assert!(created.is_err());
    }
}

#[test]
fn someone_deploying_for_another_person_gives_them_their_own_account() {
    let s = Setup::new();
    let owner = s.key(1);
    let expected = s.client().predict_address(&owner, &s.salt(0));

    // No authorization at all: a stranger got there first.
    s.e.set_auths(&[]);
    s.client().deploy(&owner, &s.salt(0));
    // The stranger's own passkey can't reach the owner's address.
    assert_ne!(s.client().deploy(&s.key(9), &s.salt(0)), expected);

    let keys = IntentAccountClient::new(&s.e, &expected).keys();
    assert_eq!(keys.cloud, owner);
    assert_eq!(keys.phone, None);
    assert!(keys.recovery.is_empty());
}

#[test]
fn deploying_again_returns_the_same_account_untouched() {
    let s = Setup::new();
    let account = s.client().deploy(&s.key(1), &s.salt(0));
    let client = IntentAccountClient::new(&s.e, &account);
    s.e.mock_all_auths();
    client.turn_on_two_keys(&s.key(2), &RecoveryKey::Passkey(s.key(3)));

    assert_eq!(s.client().deploy(&s.key(1), &s.salt(0)), account);
    assert!(s.e.events().all().events().is_empty());
    assert_eq!(client.keys().phone, Some(s.key(2)));
}

#[test]
fn deploying_announces_the_account() {
    let s = Setup::new();
    s.client().deploy(&s.key(1), &s.salt(0));
    let events = s.e.events().all().filter_by_contract(&s.factory);
    assert_eq!(events.events().len(), 1);
}

#[test]
fn money_sent_before_deployment_is_there_afterwards() {
    let s = Setup::new();
    let token =
        s.e.register_stellar_asset_contract_v2(Address::generate(&s.e))
            .address();
    let address = s.client().predict_address(&s.key(1), &s.salt(0));
    s.e.mock_all_auths();
    StellarAssetClient::new(&s.e, &token).mint(&address, &500);

    s.client().deploy(&s.key(1), &s.salt(0));
    let balance = TokenClient::new(&s.e, &token).balance(&address);
    assert_eq!(balance, 500);
}

#[test]
fn the_passkey_and_the_salt_both_change_the_address() {
    let s = Setup::new();
    let address = |key, salt| s.client().predict_address(&s.key(key), &s.salt(salt));
    assert_ne!(address(1, 0), address(2, 0));
    assert_ne!(address(1, 0), address(1, 1));
}

#[test]
fn a_malformed_key_gets_no_address() {
    let s = Setup::new();
    let key = BytesN::from_array(&s.e, &[2; 65]);
    assert_eq!(
        s.client().try_predict_address(&key, &s.salt(0)),
        Err(Ok(FactoryError::InvalidKey))
    );
    assert_eq!(
        s.client().try_deploy(&key, &s.salt(0)),
        Err(Ok(FactoryError::InvalidKey))
    );
}

#[test]
fn the_configuration_is_readable() {
    let s = Setup::new();
    let config = s.client().config();
    assert_eq!(config.account_wasm, s.account_wasm);
    assert_eq!(config.verifier, s.verifier);
    assert_eq!(config.session_verifier, s.session_verifier);
    assert_eq!(config.limits, vec![&s.e, s.limit.clone()]);
}

#[test]
fn addresses_match_the_ones_computed_off_chain() {
    let mut lines = VECTORS.lines();
    let e = Env::default();
    let passphrase = Bytes::from_slice(&e, b"Test SDF Network ; September 2015");
    let network_id = e.crypto().sha256(&passphrase).to_array();
    e.ledger().set_network_id(network_id);
    let factory = Address::from_str(&e, lines.next().unwrap());
    let s = Setup::at(e, factory);

    let mut checked = 0;
    for line in lines {
        let fields: Vec<&str> = line.split(' ').collect();
        let predicted = s
            .client()
            .predict_address(&hex(&s.e, fields[0]), &hex(&s.e, fields[1]));
        let predicted: String = format!("{}", predicted.to_string());
        assert_eq!(predicted, fields[2]);
        checked += 1;
    }
    assert!(checked >= 100);
}
