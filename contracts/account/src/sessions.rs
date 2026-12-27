//! Narrow, expiring permission for an agent to act without the passkey.

use soroban_sdk::{
    auth::{Context, ContractContext},
    contractevent, contracttype, symbol_short, vec, Address, BytesN, Env, Map, String, Symbol,
    TryFromVal, Val, Vec, I256, U256,
};
use stellar_accounts::smart_account::{
    self, ContextRuleType, Signer, SMART_ACCOUNT_EXTEND_AMOUNT, SMART_ACCOUNT_TTL_THRESHOLD,
};

use crate::{
    window::{self, Spend},
    AccountError,
};

pub const MAX_SESSIONS: u32 = 10;
pub const MAX_SCOPES: u32 = 8;
pub const MAX_SESSION_DAYS: u32 = 180;
pub const MAX_SESSION_SECONDS: u64 = MAX_SESSION_DAYS as u64 * 24 * 60 * 60;

/// One call the session may make.
#[contracttype]
#[derive(Clone)]
pub struct Scope {
    pub contract: Address,
    pub function: Symbol,
    /// Arguments fixed at grant time, by position. An argument left out may
    /// only be a number, a boolean or this account's own address, so nothing
    /// that could redirect money is ever left open.
    pub pins: Map<u32, Val>,
}

#[contracttype]
#[derive(Clone)]
pub struct SessionTerms {
    /// The only asset the session may move, and what its caps are counted in.
    pub asset: Address,
    pub scope: Vec<Scope>,
    pub per_call: i128,
    /// In any 24 hours.
    pub per_day: i128,
    /// In any `period_days` days.
    pub per_period: Option<i128>,
    /// 1 to 180, or 0 without a `per_period`.
    pub period_days: u32,
    /// Over the session's whole life.
    pub total: Option<i128>,
    /// Ledger timestamp from which the session no longer works.
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone)]
pub struct Session {
    pub key: BytesN<32>,
    /// The context rule a signature from this key must name.
    pub rule_id: u32,
    pub terms: SessionTerms,
    /// What counts against `per_day` right now.
    pub spent_day: i128,
    /// What counts against `per_period` right now.
    pub spent_period: i128,
    pub spent_total: i128,
}

#[contractevent]
pub struct SessionGranted {
    #[topic]
    pub key: BytesN<32>,
    pub expires_at: u64,
}

#[contractevent]
pub struct SessionUsed {
    #[topic]
    pub key: BytesN<32>,
    pub spent: i128,
}

#[contractevent]
pub struct SessionRevoked {
    #[topic]
    pub key: BytesN<32>,
}

/// Keys are stored by name, so none may share one with `DataKey`, `LimitKey` or
/// OpenZeppelin's own.
#[contracttype]
enum SessionKey {
    SessionVerifier,
    /// Every session's key and rule.
    Sessions,
    /// A session's terms and spending, by rule.
    Session(u32),
}

#[contracttype]
#[derive(Clone)]
pub struct SessionRef {
    pub key: BytesN<32>,
    pub rule_id: u32,
}

#[contracttype]
#[derive(Clone)]
struct Stored {
    terms: SessionTerms,
    day: Vec<Spend>,
    period: Vec<Spend>,
    total: i128,
}

pub fn init(e: &Env, verifier: &Address) {
    e.storage()
        .instance()
        .set(&SessionKey::SessionVerifier, verifier);
}

pub fn verifier(e: &Env) -> Address {
    e.storage()
        .instance()
        .get(&SessionKey::SessionVerifier)
        .expect("set by the constructor")
}

pub fn list(e: &Env) -> Vec<Session> {
    let sessions = refs(e).iter().map(|SessionRef { key, rule_id }| {
        let stored = load(e, rule_id);
        Session {
            key,
            rule_id,
            spent_day: window::spent(e, &stored.day, 1),
            spent_period: match stored.terms.per_period {
                Some(_) => window::spent(e, &stored.period, stored.terms.period_days),
                None => 0,
            },
            spent_total: stored.total,
            terms: stored.terms,
        }
    });
    Vec::from_iter(e, sessions)
}

pub fn grant(e: &Env, key: BytesN<32>, terms: SessionTerms) -> Result<(), AccountError> {
    if !are_valid(e, &terms) {
        return Err(AccountError::InvalidSession);
    }
    let mut refs = refs(e);
    if refs.iter().any(|s| s.key == key) {
        return Err(AccountError::SessionExists);
    }
    if refs.len() >= MAX_SESSIONS {
        return Err(AccountError::TooManySessions);
    }
    let rule_id = smart_account::add_context_rule(
        e,
        &ContextRuleType::Default,
        &String::from_str(e, "session"),
        None,
        &vec![e, Signer::External(verifier(e), key.clone().into())],
        &Map::new(e),
    )
    .id;
    refs.push_back(SessionRef {
        key: key.clone(),
        rule_id,
    });
    set_refs(e, &refs);
    let expires_at = terms.expires_at;
    let stored = Stored {
        terms,
        day: Vec::new(e),
        period: Vec::new(e),
        total: 0,
    };
    save(e, rule_id, &stored);
    SessionGranted { key, expires_at }.publish(e);
    Ok(())
}

/// Ends a session. Until it expires, that needs the main keys.
pub fn revoke(e: &Env, key: BytesN<32>) -> Result<(), AccountError> {
    let mut refs = refs(e);
    let index = refs
        .iter()
        .position(|s| s.key == key)
        .ok_or(AccountError::SessionNotFound)? as u32;
    let session = refs.get_unchecked(index);
    if !has_expired(e, &load(e, session.rule_id).terms) {
        e.current_contract_address().require_auth();
    }
    remove(e, session);
    refs.remove(index);
    set_refs(e, &refs);
    Ok(())
}

pub fn revoke_all(e: &Env) {
    for session in refs(e).iter() {
        remove(e, session);
    }
    set_refs(e, &Vec::new(e));
}

/// The session whose rule this is, if it is one.
pub fn by_rule(e: &Env, rule_id: u32) -> Option<SessionRef> {
    refs(e).iter().find(|s| s.rule_id == rule_id)
}

/// Checks one approval against the session's terms and counts it. `contexts`
/// starts with the call the agent makes, followed by the calls that one makes
/// on the account's behalf.
pub fn spend(
    e: &Env,
    session: SessionRef,
    contexts: &Vec<Context>,
    outgoing: &Map<Address, i128>,
) -> Result<(), AccountError> {
    let mut stored = load(e, session.rule_id);
    let terms = stored.terms.clone();
    if has_expired(e, &terms) {
        return Err(AccountError::SessionExpired);
    }
    if !is_in_scope(e, &terms, contexts) || outgoing.keys().iter().any(|a| a != terms.asset) {
        return Err(AccountError::SessionOutOfScope);
    }

    let amount = outgoing.get(terms.asset).unwrap_or(0);
    if amount > terms.per_call {
        return Err(AccountError::SessionCallCap);
    }
    if amount > terms.per_day - window::spent(e, &stored.day, 1) {
        return Err(AccountError::SessionDailyCap);
    }
    if let Some(cap) = terms.per_period {
        if amount > cap - window::spent(e, &stored.period, terms.period_days) {
            return Err(AccountError::SessionPeriodCap);
        }
        window::record(e, &mut stored.period, terms.period_days, amount);
    }
    if terms.total.is_some_and(|cap| amount > cap - stored.total) {
        return Err(AccountError::SessionTotalCap);
    }
    window::record(e, &mut stored.day, 1, amount);
    stored.total += amount;
    save(e, session.rule_id, &stored);
    SessionUsed {
        key: session.key,
        spent: amount,
    }
    .publish(e);
    Ok(())
}

fn are_valid(e: &Env, terms: &SessionTerms) -> bool {
    let now = e.ledger().timestamp();
    let period_is_valid = match terms.per_period {
        Some(cap) => cap >= terms.per_call && (1..=MAX_SESSION_DAYS).contains(&terms.period_days),
        None => terms.period_days == 0,
    };
    let transfer = symbol_short!("transfer");
    terms.per_call > 0
        && terms.per_day >= terms.per_call
        && period_is_valid
        && terms.total.is_none_or(|cap| cap >= terms.per_call)
        && terms.expires_at > now
        && terms.expires_at <= now + MAX_SESSION_SECONDS
        && (1..=MAX_SCOPES).contains(&terms.scope.len())
        && terms.scope.iter().all(|scope| {
            scope.contract != e.current_contract_address()
                && (scope.contract != terms.asset
                    || (scope.function == transfer && scope.pins.contains_key(1)))
        })
}

fn is_in_scope(e: &Env, terms: &SessionTerms, contexts: &Vec<Context>) -> bool {
    let mut contexts = contexts.iter();
    let Some(Context::Contract(root)) = contexts.next() else {
        return false;
    };
    if !terms.scope.iter().any(|scope| matches(e, &scope, &root)) {
        return false;
    }
    let transfer = symbol_short!("transfer");
    contexts.all(|context| match context {
        Context::Contract(call) => {
            root.contract != terms.asset && call.contract == terms.asset && call.fn_name == transfer
        }
        _ => false,
    })
}

fn matches(e: &Env, scope: &Scope, call: &ContractContext) -> bool {
    scope.contract == call.contract
        && scope.function == call.fn_name
        && scope.pins.keys().iter().all(|i| i < call.args.len())
        && call
            .args
            .iter()
            .enumerate()
            .all(|(i, arg)| match scope.pins.get(i as u32) {
                Some(pin) => vec![e, pin] == vec![e, arg],
                None => is_harmless(e, &arg),
            })
}

/// Whether an argument that was not agreed can be accepted anyway.
fn is_harmless(e: &Env, arg: &Val) -> bool {
    fn is<T: TryFromVal<Env, Val>>(e: &Env, arg: &Val) -> bool {
        T::try_from_val(e, arg).is_ok()
    }
    Address::try_from_val(e, arg).is_ok_and(|a| a == e.current_contract_address())
        || is::<bool>(e, arg)
        || is::<u32>(e, arg)
        || is::<i32>(e, arg)
        || is::<u64>(e, arg)
        || is::<i64>(e, arg)
        || is::<u128>(e, arg)
        || is::<i128>(e, arg)
        || is::<U256>(e, arg)
        || is::<I256>(e, arg)
}

fn has_expired(e: &Env, terms: &SessionTerms) -> bool {
    e.ledger().timestamp() >= terms.expires_at
}

fn remove(e: &Env, session: SessionRef) {
    smart_account::remove_context_rule(e, session.rule_id);
    e.storage()
        .persistent()
        .remove(&SessionKey::Session(session.rule_id));
    SessionRevoked { key: session.key }.publish(e);
}

fn refs(e: &Env) -> Vec<SessionRef> {
    e.storage()
        .instance()
        .get(&SessionKey::Sessions)
        .unwrap_or(Vec::new(e))
}

fn set_refs(e: &Env, refs: &Vec<SessionRef>) {
    e.storage().instance().set(&SessionKey::Sessions, refs);
}

fn load(e: &Env, rule_id: u32) -> Stored {
    e.storage()
        .persistent()
        .get(&SessionKey::Session(rule_id))
        .expect("set when granted")
}

fn save(e: &Env, rule_id: u32, stored: &Stored) {
    let key = SessionKey::Session(rule_id);
    e.storage().persistent().set(&key, stored);
    e.storage().persistent().extend_ttl(
        &key,
        SMART_ACCOUNT_TTL_THRESHOLD,
        SMART_ACCOUNT_EXTEND_AMOUNT,
    );
}
