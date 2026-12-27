#![no_std]
//! The smart account behind every Intent user on Stellar.
//!
//! Two keys control the account: a passkey the person's cloud account keeps, and
//! a key that never leaves their phone. Once both are in place everything needs
//! both. Until then the passkey is enough, because a phone lost before there is
//! a recovery key would take the money with it.
//!
//! Up to three recovery keys can each help replace one of the two, together with
//! the other one and after a delay, and can do nothing else. An agent may be
//! given a session key with narrow, expiring terms. Everything that leaves
//! counts against a daily limit per asset, whoever signs. Intent holds no key to
//! it.
//!
//! Signature checking and rule storage are OpenZeppelin's smart account, which asks
//! for every signer on a context rule. `__check_auth` ties each rule to what it
//! may do before handing over. OpenZeppelin's own rule management functions are
//! deliberately not exposed: they would let a rule exist that has no purpose.

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    panic_with_error, vec, Address, BytesN, Env, Map, String, Symbol, TryFromVal, Vec,
};
use stellar_accounts::smart_account::{
    self, AuthPayload, ContextRuleType, Signer, SmartAccountError, SMART_ACCOUNT_EXTEND_AMOUNT,
    SMART_ACCOUNT_TTL_THRESHOLD,
};

mod limits;
mod sessions;
mod window;

pub use limits::{AssetLimit, LimitInfo, PendingLimit, LIMIT_RAISE_DELAY};
pub use sessions::{
    Scope, Session, SessionTerms, MAX_SCOPES, MAX_SESSIONS, MAX_SESSION_DAYS, MAX_SESSION_SECONDS,
};

use sessions::SessionRef;

#[cfg(test)]
mod test;

/// How long a recovery waits before it can finish, in seconds. The two main
/// keys together can cancel it at any point until it does.
pub const RECOVERY_DELAY: u64 = 48 * 60 * 60;

pub const MAX_RECOVERY_KEYS: u32 = 3;

#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AccountError {
    InvalidKey = 1,
    KeyExists = 2,
    KeyNotFound = 3,
    LastRecoveryKey = 4,
    TooManyRecovery = 5,
    RecoveryPending = 6,
    NoRecovery = 7,
    RecoveryTooEarly = 8,
    NotAuthorised = 9,
    InvalidAmount = 10,
    CapAboveLimit = 11,
    NoLimitForAsset = 12,
    PaymentCapExceeded = 13,
    DailyLimitExceeded = 14,
    InvalidSession = 15,
    TooManySessions = 16,
    SessionExists = 17,
    SessionNotFound = 18,
    SessionExpired = 19,
    SessionOutOfScope = 20,
    SessionCallCap = 21,
    SessionDailyCap = 22,
    SessionPeriodCap = 23,
    SessionTotalCap = 24,
    OneKeyOnly = 25,
    TwoKeysAlready = 26,
}

#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum MainKey {
    /// The passkey, kept by the person's Apple or Google account.
    Cloud = 0,
    /// The key in the phone's secure chip.
    Phone = 1,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryKey {
    /// A passkey on another device, as an uncompressed P-256 public key.
    Passkey(BytesN<65>),
    /// An ed25519 key a specialist keeps, for someone who recovers by email.
    Email(BytesN<32>),
    /// Another Stellar account.
    Wallet(Address),
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryRules {
    pub key: RecoveryKey,
    /// The rule this key and the phone key sign under to replace the cloud key.
    pub cloud_lost: u32,
    /// The rule this key and the cloud key sign under to replace the phone key.
    pub phone_lost: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys {
    /// Uncompressed P-256 public key: `0x04 || X || Y`.
    pub cloud: BytesN<65>,
    /// In the same form. None until the account has two keys.
    pub phone: Option<BytesN<65>>,
    /// The rule for everything except starting a recovery.
    pub rule_id: u32,
    pub recovery: Vec<RecoveryRules>,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub lost: MainKey,
    pub new_key: BytesN<65>,
    /// Ledger timestamp from which the recovery can finish.
    pub ready_at: u64,
}

#[contractevent]
pub struct TwoKeysOn {
    pub phone: BytesN<65>,
}

#[contractevent]
pub struct RecoveryKeyAdded {
    pub key: RecoveryKey,
}

#[contractevent]
pub struct RecoveryKeyRemoved {
    pub key: RecoveryKey,
}

#[contractevent]
pub struct KeyReplaced {
    pub which: MainKey,
    pub old_key: BytesN<65>,
    pub new_key: BytesN<65>,
}

#[contractevent]
pub struct RecoveryStarted {
    pub lost: MainKey,
    pub new_key: BytesN<65>,
    pub ready_at: u64,
}

#[contractevent]
pub struct RecoveryCancelled {
    pub lost: MainKey,
    pub new_key: BytesN<65>,
}

#[contracttype]
enum DataKey {
    PasskeyVerifier,
    PhoneVerifier,
    Keys,
    Recovery,
}

#[contract]
pub struct IntentAccount;

#[contractimpl]
impl IntentAccount {
    /// The verifiers are shared by all accounts and fixed for this one's life.
    /// `limits` are in force from the first moment.
    pub fn __constructor(
        e: &Env,
        verifier: Address,
        phone_verifier: Address,
        session_verifier: Address,
        cloud: BytesN<65>,
        limits: Vec<AssetLimit>,
    ) -> Result<(), AccountError> {
        validate_key(&cloud)?;
        let storage = e.storage().instance();
        storage.set(&DataKey::PasskeyVerifier, &verifier);
        storage.set(&DataKey::PhoneVerifier, &phone_verifier);
        sessions::init(e, &session_verifier);
        let signer = main_signer(e, MainKey::Cloud, &cloud);
        let keys = Keys {
            cloud,
            phone: None,
            rule_id: add_rule(e, &ContextRuleType::Default, "main", vec![e, signer]),
            recovery: Vec::new(e),
        };
        set_keys(e, &keys);
        for limit in limits.iter() {
            limits::init(e, limit)?;
        }
        extend_ttl(e);
        Ok(())
    }

    /// The limit on an asset now. One without a limit can't be spent at all.
    pub fn limit(e: &Env, asset: Address) -> Option<LimitInfo> {
        limits::info(e, asset)
    }

    /// The raise waiting to replace the limit on an asset.
    pub fn pending_limit(e: &Env, asset: Address) -> Option<PendingLimit> {
        limits::pending(e, asset)
    }

    /// Changes a limit. Lowering is immediate and raising waits
    /// `LIMIT_RAISE_DELAY`. Setting the current limit again cancels a raise.
    /// Needs the main keys.
    pub fn set_limit(e: &Env, limit: AssetLimit) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        limits::set(e, limit)
    }

    pub fn list_sessions(e: &Env) -> Vec<Session> {
        sessions::list(e)
    }

    /// Lets an agent's ed25519 key act within `terms`. Needs the main keys.
    pub fn grant_session(
        e: &Env,
        key: BytesN<32>,
        terms: SessionTerms,
    ) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        sessions::grant(e, key, terms)
    }

    /// Ends a session. Needs the main keys, unless it has already expired.
    pub fn revoke_session(e: &Env, key: BytesN<32>) -> Result<(), AccountError> {
        sessions::revoke(e, key)
    }

    pub fn keys(e: &Env) -> Keys {
        keys(e)
    }

    /// Adds the phone key and the first recovery key together. From here on
    /// everything needs both main keys. Needs the passkey.
    pub fn turn_on_two_keys(
        e: &Env,
        phone: BytesN<65>,
        recovery: RecoveryKey,
    ) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        let mut keys = keys(e);
        if keys.phone.is_some() {
            return Err(AccountError::TwoKeysAlready);
        }
        validate_unused(e, &keys, &phone)?;
        smart_account::add_signer(e, keys.rule_id, &main_signer(e, MainKey::Phone, &phone));
        keys.phone = Some(phone.clone());
        add_recovery_key(e, &mut keys, recovery)?;
        set_keys(e, &keys);
        TwoKeysOn { phone }.publish(e);
        Ok(())
    }

    /// Needs the main keys, and only once there are two.
    pub fn add_recovery(e: &Env, key: RecoveryKey) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        let mut keys = keys(e);
        if keys.recovery.len() >= MAX_RECOVERY_KEYS {
            return Err(AccountError::TooManyRecovery);
        }
        add_recovery_key(e, &mut keys, key)?;
        set_keys(e, &keys);
        Ok(())
    }

    /// Removes a recovery key, along with any recovery in progress, since that
    /// key may be the one that started it. The last one stays: without it a
    /// lost phone would take the money with it. Needs the main keys.
    pub fn remove_recovery(e: &Env, key: RecoveryKey) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        let mut keys = keys(e);
        let index = keys
            .recovery
            .iter()
            .position(|r| r.key == key)
            .ok_or(AccountError::KeyNotFound)? as u32;
        if keys.recovery.len() == 1 {
            return Err(AccountError::LastRecoveryKey);
        }
        let rules = keys.recovery.get_unchecked(index);
        smart_account::remove_context_rule(e, rules.cloud_lost);
        smart_account::remove_context_rule(e, rules.phone_lost);
        keys.recovery.remove(index);
        set_keys(e, &keys);
        RecoveryKeyRemoved { key }.publish(e);
        drop_recovery(e);
        Ok(())
    }

    /// Moves the account to a new phone at once, while the old one still
    /// works. Needs the main keys. The cloud key has no such shortcut: whoever
    /// can unlock a stolen phone could use it to lock the owner out.
    pub fn replace_phone(e: &Env, new_key: BytesN<65>) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        let mut keys = keys(e);
        if keys.phone.is_none() {
            return Err(AccountError::OneKeyOnly);
        }
        validate_unused(e, &keys, &new_key)?;
        replace(e, &mut keys, MainKey::Phone, new_key)?;
        drop_recovery(e);
        Ok(())
    }

    pub fn pending_recovery(e: &Env) -> Option<Recovery> {
        e.storage().instance().get(&DataKey::Recovery)
    }

    /// Starts replacing the main key that was lost. Needs the other main key
    /// and a recovery key.
    pub fn start_recovery(e: &Env, lost: MainKey, new_key: BytesN<65>) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        if Self::pending_recovery(e).is_some() {
            return Err(AccountError::RecoveryPending);
        }
        validate_unused(e, &keys(e), &new_key)?;
        let ready_at = e.ledger().timestamp() + RECOVERY_DELAY;
        let recovery = Recovery {
            lost,
            new_key: new_key.clone(),
            ready_at,
        };
        e.storage().instance().set(&DataKey::Recovery, &recovery);
        RecoveryStarted {
            lost,
            new_key,
            ready_at,
        }
        .publish(e);
        Ok(())
    }

    /// Stops a recovery. Needs the main keys.
    pub fn cancel_recovery(e: &Env) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        if !drop_recovery(e) {
            return Err(AccountError::NoRecovery);
        }
        Ok(())
    }

    /// Swaps in the new key once the delay has passed, and ends every session
    /// granted with the lost one. Anyone may call this: the outcome was fixed
    /// when the recovery started.
    pub fn complete_recovery(e: &Env) -> Result<(), AccountError> {
        let recovery = Self::pending_recovery(e).ok_or(AccountError::NoRecovery)?;
        if e.ledger().timestamp() < recovery.ready_at {
            return Err(AccountError::RecoveryTooEarly);
        }
        e.storage().instance().remove(&DataKey::Recovery);
        replace(e, &mut keys(e), recovery.lost, recovery.new_key)?;
        sessions::revoke_all(e);
        extend_ttl(e);
        Ok(())
    }
}

#[contractimpl]
impl CustomAccountInterface for IntentAccount {
    type Error = SmartAccountError;
    type Signature = AuthPayload;

    fn __check_auth(
        e: Env,
        signature_payload: Hash<32>,
        signatures: AuthPayload,
        auth_contexts: Vec<Context>,
    ) -> Result<(), SmartAccountError> {
        let rule_ids = &signatures.context_rule_ids;
        let session = rule_ids.first().and_then(|id| sessions::by_rule(&e, id));
        let allowed = match &session {
            Some(session) => rule_ids.iter().all(|id| id == session.rule_id),
            None => are_allowed(&e, rule_ids, &auth_contexts),
        };
        if !allowed {
            panic_with_error!(&e, AccountError::NotAuthorised);
        }
        smart_account::do_check_auth(&e, &signature_payload, &signatures, &auth_contexts)?;
        if let Err(error) = spend(&e, session, &auth_contexts) {
            panic_with_error!(&e, error);
        }
        extend_ttl(&e);
        Ok(())
    }
}

/// Whether each rule named may authorise the call it is named for.
fn are_allowed(e: &Env, rule_ids: &Vec<u32>, contexts: &Vec<Context>) -> bool {
    let keys = keys(e);
    contexts.iter().zip(rule_ids.iter()).all(|(context, id)| {
        let replaces = keys.recovery.iter().find_map(|rules| match id {
            id if id == rules.cloud_lost => Some(MainKey::Cloud),
            id if id == rules.phone_lost => Some(MainKey::Phone),
            _ => None,
        });
        match recovery_call(e, &context) {
            Some(lost) => lost.is_some() && lost == replaces,
            None => id == keys.rule_id,
        }
    })
}

fn spend(
    e: &Env,
    session: Option<SessionRef>,
    contexts: &Vec<Context>,
) -> Result<(), AccountError> {
    let outgoing = limits::outgoing(e, contexts)?;
    if let Some(session) = session {
        sessions::spend(e, session, contexts, &outgoing)?;
    }
    limits::spend(e, &outgoing)
}

/// Whether this starts a recovery, and of which key. A recovery rule may
/// authorise nothing else, and no other rule may authorise this.
fn recovery_call(e: &Env, context: &Context) -> Option<Option<MainKey>> {
    match context {
        Context::Contract(call)
            if call.contract == e.current_contract_address()
                && call.fn_name == Symbol::new(e, "start_recovery") =>
        {
            let lost = call.args.get(0);
            Some(lost.and_then(|lost| MainKey::try_from_val(e, &lost).ok()))
        }
        _ => None,
    }
}

fn validate_key(key: &BytesN<65>) -> Result<(), AccountError> {
    if key.get_unchecked(0) != 0x04 {
        return Err(AccountError::InvalidKey);
    }
    Ok(())
}

fn validate_unused(e: &Env, keys: &Keys, key: &BytesN<65>) -> Result<(), AccountError> {
    validate_key(key)?;
    let is_incoming = IntentAccount::pending_recovery(e).is_some_and(|r| r.new_key == *key);
    let is_recovery = keys
        .recovery
        .iter()
        .any(|r| r.key == RecoveryKey::Passkey(key.clone()));
    if is_incoming || is_recovery || keys.cloud == *key || keys.phone.as_ref() == Some(key) {
        return Err(AccountError::KeyExists);
    }
    Ok(())
}

fn add_recovery_key(e: &Env, keys: &mut Keys, key: RecoveryKey) -> Result<(), AccountError> {
    let phone = keys.phone.clone().ok_or(AccountError::OneKeyOnly)?;
    if let RecoveryKey::Passkey(passkey) = &key {
        validate_unused(e, keys, passkey)?;
    }
    if keys.recovery.iter().any(|r| r.key == key) {
        return Err(AccountError::KeyExists);
    }
    let own_calls = ContextRuleType::CallContract(e.current_contract_address());
    let with = |name, main| add_rule(e, &own_calls, name, vec![e, main, recovery_signer(e, &key)]);
    keys.recovery.push_back(RecoveryRules {
        key: key.clone(),
        cloud_lost: with("cloud lost", main_signer(e, MainKey::Phone, &phone)),
        phone_lost: with("phone lost", main_signer(e, MainKey::Cloud, &keys.cloud)),
    });
    RecoveryKeyAdded { key }.publish(e);
    Ok(())
}

/// Puts a new main key wherever the old one signs.
fn replace(
    e: &Env,
    keys: &mut Keys,
    which: MainKey,
    new_key: BytesN<65>,
) -> Result<(), AccountError> {
    let old_key = match which {
        MainKey::Cloud => keys.cloud.clone(),
        MainKey::Phone => keys.phone.clone().ok_or(AccountError::OneKeyOnly)?,
    };
    let (old, new) = (
        main_signer(e, which, &old_key),
        main_signer(e, which, &new_key),
    );
    let old_id = smart_account::get_signer_id(e, &old);
    let swap = |rule_id| {
        smart_account::add_signer(e, rule_id, &new);
        smart_account::remove_signer(e, rule_id, old_id);
    };
    swap(keys.rule_id);
    for rules in keys.recovery.iter() {
        // A main key signs only the rules for losing the other one.
        swap(match which {
            MainKey::Cloud => rules.phone_lost,
            MainKey::Phone => rules.cloud_lost,
        });
    }
    match which {
        MainKey::Cloud => keys.cloud = new_key.clone(),
        MainKey::Phone => keys.phone = Some(new_key.clone()),
    }
    set_keys(e, keys);
    KeyReplaced {
        which,
        old_key,
        new_key,
    }
    .publish(e);
    Ok(())
}

fn main_signer(e: &Env, which: MainKey, key: &BytesN<65>) -> Signer {
    let verifier = match which {
        MainKey::Cloud => DataKey::PasskeyVerifier,
        MainKey::Phone => DataKey::PhoneVerifier,
    };
    Signer::External(verifier_at(e, &verifier), key.clone().into())
}

fn recovery_signer(e: &Env, key: &RecoveryKey) -> Signer {
    match key {
        RecoveryKey::Passkey(key) => main_signer(e, MainKey::Cloud, key),
        RecoveryKey::Email(key) => Signer::External(sessions::verifier(e), key.clone().into()),
        RecoveryKey::Wallet(address) => Signer::Delegated(address.clone()),
    }
}

fn verifier_at(e: &Env, key: &DataKey) -> Address {
    e.storage()
        .instance()
        .get(key)
        .expect("set by the constructor")
}

fn add_rule(e: &Env, scope: &ContextRuleType, name: &str, signers: Vec<Signer>) -> u32 {
    let name = String::from_str(e, name);
    smart_account::add_context_rule(e, scope, &name, None, &signers, &Map::new(e)).id
}

fn keys(e: &Env) -> Keys {
    e.storage()
        .instance()
        .get(&DataKey::Keys)
        .expect("set by the constructor")
}

fn set_keys(e: &Env, keys: &Keys) {
    e.storage().instance().set(&DataKey::Keys, keys);
}

/// Forgets a recovery in progress. False if there was none.
fn drop_recovery(e: &Env) -> bool {
    let Some(Recovery { lost, new_key, .. }) = IntentAccount::pending_recovery(e) else {
        return false;
    };
    e.storage().instance().remove(&DataKey::Recovery);
    RecoveryCancelled { lost, new_key }.publish(e);
    true
}

fn extend_ttl(e: &Env) {
    e.storage()
        .instance()
        .extend_ttl(SMART_ACCOUNT_TTL_THRESHOLD, SMART_ACCOUNT_EXTEND_AMOUNT);
}
