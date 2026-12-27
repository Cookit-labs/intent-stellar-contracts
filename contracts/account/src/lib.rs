#![no_std]
//! The smart account behind every Intent user on Stellar.
//!
//! One main passkey controls the account. Up to three recovery passkeys can
//! replace a lost main passkey after a delay, and can do nothing else. An agent
//! may be given a session key with narrow, expiring terms. Everything that
//! leaves counts against a daily limit per asset, whoever signs. Intent holds
//! no key to it.
//!
//! Signature checking and rule storage are OpenZeppelin's smart account. Each
//! passkey gets its own context rule, and `__check_auth` ties each rule to a
//! role before handing over. OpenZeppelin's own rule management functions are
//! deliberately not exposed: they would let a rule exist that has no role.

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    panic_with_error, vec, Address, BytesN, Env, Map, String, Symbol, Vec,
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

/// How long a recovery waits before it can finish, in seconds. The main
/// passkey can cancel it at any point until it does.
pub const RECOVERY_DELAY: u64 = 48 * 60 * 60;

pub const MAX_RECOVERY_SIGNERS: u32 = 3;

#[contracterror]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AccountError {
    InvalidKey = 1,
    SignerExists = 2,
    SignerNotFound = 3,
    LastSigner = 4,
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
}

#[contracttype]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Role {
    Main = 0,
    Recovery = 1,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignerInfo {
    /// Uncompressed P-256 public key: `0x04 || X || Y`.
    pub key: BytesN<65>,
    pub role: Role,
    /// The context rule a signature from this passkey must name.
    pub rule_id: u32,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub new_main: BytesN<65>,
    /// Ledger timestamp from which the recovery can finish.
    pub ready_at: u64,
}

#[contractevent]
pub struct PasskeyAdded {
    pub key: BytesN<65>,
}

#[contractevent]
pub struct PasskeyRemoved {
    pub key: BytesN<65>,
}

#[contractevent]
pub struct RecoveryStarted {
    pub new_main: BytesN<65>,
    pub ready_at: u64,
}

#[contractevent]
pub struct RecoveryCancelled {
    pub new_main: BytesN<65>,
}

#[contractevent]
pub struct RecoveryCompleted {
    pub old_main: BytesN<65>,
    pub new_main: BytesN<65>,
}

#[contracttype]
enum DataKey {
    Verifier,
    /// The main passkey first, then the recovery passkeys.
    Signers,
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
        session_verifier: Address,
        main: BytesN<65>,
        limits: Vec<AssetLimit>,
    ) -> Result<(), AccountError> {
        validate_key(&main)?;
        e.storage().instance().set(&DataKey::Verifier, &verifier);
        let rule_id = add_rule(e, &ContextRuleType::Default, "main", &main);
        let main = SignerInfo {
            key: main,
            role: Role::Main,
            rule_id,
        };
        set_signers(e, &vec![e, main]);
        sessions::init(e, &session_verifier);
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
    /// Needs the main passkey.
    pub fn set_limit(e: &Env, limit: AssetLimit) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        limits::set(e, limit)
    }

    pub fn list_sessions(e: &Env) -> Vec<Session> {
        sessions::list(e)
    }

    /// Lets an agent's ed25519 key act within `terms`. Needs the main passkey.
    pub fn grant_session(
        e: &Env,
        key: BytesN<32>,
        terms: SessionTerms,
    ) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        sessions::grant(e, key, terms)
    }

    /// Ends a session. Needs the main passkey, unless it has already expired.
    pub fn revoke_session(e: &Env, key: BytesN<32>) -> Result<(), AccountError> {
        sessions::revoke(e, key)
    }

    /// The main passkey first, then the recovery passkeys.
    pub fn list_signers(e: &Env) -> Vec<SignerInfo> {
        signers(e)
    }

    /// Adds a recovery passkey. Needs the main passkey.
    pub fn add_signer(e: &Env, key: BytesN<65>) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        validate_unused(e, &key)?;
        let mut signers = signers(e);
        if signers.len() > MAX_RECOVERY_SIGNERS {
            return Err(AccountError::TooManyRecovery);
        }
        let own_calls = ContextRuleType::CallContract(e.current_contract_address());
        let rule_id = add_rule(e, &own_calls, "recovery", &key);
        signers.push_back(SignerInfo {
            key: key.clone(),
            role: Role::Recovery,
            rule_id,
        });
        set_signers(e, &signers);
        PasskeyAdded { key }.publish(e);
        Ok(())
    }

    /// Removes a recovery passkey, along with any recovery in progress, since
    /// the removed passkey may be the one that started it. Needs the main
    /// passkey, which can itself only be replaced through a recovery.
    pub fn remove_signer(e: &Env, key: BytesN<65>) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        let mut signers = signers(e);
        let index = signers
            .iter()
            .position(|s| s.key == key)
            .ok_or(AccountError::SignerNotFound)? as u32;
        let signer = signers.get_unchecked(index);
        if signer.role == Role::Main {
            return Err(AccountError::LastSigner);
        }
        smart_account::remove_context_rule(e, signer.rule_id);
        signers.remove(index);
        set_signers(e, &signers);
        PasskeyRemoved { key }.publish(e);
        if let Some(recovery) = take_recovery(e) {
            RecoveryCancelled {
                new_main: recovery.new_main,
            }
            .publish(e);
        }
        Ok(())
    }

    pub fn pending_recovery(e: &Env) -> Option<Recovery> {
        e.storage().instance().get(&DataKey::Recovery)
    }

    /// Starts replacing the main passkey. Needs a recovery passkey.
    pub fn start_recovery(e: &Env, new_main: BytesN<65>) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        if Self::pending_recovery(e).is_some() {
            return Err(AccountError::RecoveryPending);
        }
        validate_unused(e, &new_main)?;
        let ready_at = e.ledger().timestamp() + RECOVERY_DELAY;
        let recovery = Recovery {
            new_main: new_main.clone(),
            ready_at,
        };
        e.storage().instance().set(&DataKey::Recovery, &recovery);
        RecoveryStarted { new_main, ready_at }.publish(e);
        Ok(())
    }

    /// Stops a recovery. Needs the main passkey.
    pub fn cancel_recovery(e: &Env) -> Result<(), AccountError> {
        e.current_contract_address().require_auth();
        let recovery = take_recovery(e).ok_or(AccountError::NoRecovery)?;
        RecoveryCancelled {
            new_main: recovery.new_main,
        }
        .publish(e);
        Ok(())
    }

    /// Swaps in the new main passkey once the delay has passed, and ends every
    /// session the old one granted. Anyone may call this: the outcome was
    /// fixed when the recovery started.
    pub fn complete_recovery(e: &Env) -> Result<(), AccountError> {
        let recovery = Self::pending_recovery(e).ok_or(AccountError::NoRecovery)?;
        if e.ledger().timestamp() < recovery.ready_at {
            return Err(AccountError::RecoveryTooEarly);
        }
        take_recovery(e);

        let mut signers = signers(e);
        let mut main = signers.get_unchecked(0);
        let old_main = main.key.clone();
        let old_id = smart_account::get_signer_id(e, &passkey(e, &old_main));
        smart_account::add_signer(e, main.rule_id, &passkey(e, &recovery.new_main));
        smart_account::remove_signer(e, main.rule_id, old_id);
        main.key = recovery.new_main.clone();
        signers.set(0, main);
        set_signers(e, &signers);
        sessions::revoke_all(e);
        extend_ttl(e);
        RecoveryCompleted {
            old_main,
            new_main: recovery.new_main,
        }
        .publish(e);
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

/// Whether each passkey named may authorise the call it is named for.
fn are_allowed(e: &Env, rule_ids: &Vec<u32>, contexts: &Vec<Context>) -> bool {
    let signers = signers(e);
    contexts.iter().zip(rule_ids.iter()).all(|(context, id)| {
        match signers.iter().find(|s| s.rule_id == id) {
            Some(signer) => (signer.role == Role::Recovery) == is_start_recovery(e, &context),
            None => false,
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

/// The one call a recovery passkey may authorise, and only it may.
fn is_start_recovery(e: &Env, context: &Context) -> bool {
    match context {
        Context::Contract(call) => {
            call.contract == e.current_contract_address()
                && call.fn_name == Symbol::new(e, "start_recovery")
        }
        _ => false,
    }
}

fn validate_key(key: &BytesN<65>) -> Result<(), AccountError> {
    if key.get_unchecked(0) != 0x04 {
        return Err(AccountError::InvalidKey);
    }
    Ok(())
}

fn validate_unused(e: &Env, key: &BytesN<65>) -> Result<(), AccountError> {
    validate_key(key)?;
    let incoming = IntentAccount::pending_recovery(e).map(|r| r.new_main);
    if incoming.as_ref() == Some(key) || signers(e).iter().any(|s| s.key == *key) {
        return Err(AccountError::SignerExists);
    }
    Ok(())
}

fn passkey(e: &Env, key: &BytesN<65>) -> Signer {
    let verifier = e
        .storage()
        .instance()
        .get(&DataKey::Verifier)
        .expect("set by the constructor");
    Signer::External(verifier, key.clone().into())
}

fn add_rule(e: &Env, scope: &ContextRuleType, name: &str, key: &BytesN<65>) -> u32 {
    smart_account::add_context_rule(
        e,
        scope,
        &String::from_str(e, name),
        None,
        &vec![e, passkey(e, key)],
        &Map::new(e),
    )
    .id
}

fn signers(e: &Env) -> Vec<SignerInfo> {
    e.storage()
        .instance()
        .get(&DataKey::Signers)
        .expect("set by the constructor")
}

fn set_signers(e: &Env, signers: &Vec<SignerInfo>) {
    e.storage().instance().set(&DataKey::Signers, signers);
}

fn take_recovery(e: &Env) -> Option<Recovery> {
    let recovery = IntentAccount::pending_recovery(e);
    e.storage().instance().remove(&DataKey::Recovery);
    recovery
}

fn extend_ttl(e: &Env) {
    e.storage()
        .instance()
        .extend_ttl(SMART_ACCOUNT_TTL_THRESHOLD, SMART_ACCOUNT_EXTEND_AMOUNT);
}
