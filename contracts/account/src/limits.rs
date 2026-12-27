//! What the account may spend, whoever signs: the main passkey or a session.

use soroban_sdk::{
    auth::Context, contractevent, contracttype, symbol_short, Address, Env, Map, TryFromVal, Vec,
};
use stellar_accounts::smart_account::{SMART_ACCOUNT_EXTEND_AMOUNT, SMART_ACCOUNT_TTL_THRESHOLD};

use crate::{
    window::{self, Spend},
    AccountError,
};

/// How long a raised limit waits before it applies, in seconds. Lowering one
/// is immediate. Someone holding an unlocked phone therefore can't spend past
/// the limit for a day, during which the owner can put it back.
pub const LIMIT_RAISE_DELAY: u64 = 24 * 60 * 60;

/// Amounts are in the asset's smallest unit.
#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetLimit {
    pub asset: Address,
    /// The most that may leave in any 24 hours.
    pub daily: i128,
    /// The most that may leave in one approval. Equal to `daily` when the user
    /// has not set a lower one.
    pub per_payment: i128,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingLimit {
    pub daily: i128,
    pub per_payment: i128,
    pub starts_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitInfo {
    pub daily: i128,
    pub per_payment: i128,
    /// What counts against `daily` right now.
    pub spent: i128,
}

#[contractevent]
pub struct LimitChanged {
    #[topic]
    pub asset: Address,
    pub daily: i128,
    pub per_payment: i128,
}

#[contractevent]
pub struct LimitRaiseQueued {
    #[topic]
    pub asset: Address,
    pub daily: i128,
    pub per_payment: i128,
    pub starts_at: u64,
}

#[contracttype]
enum LimitKey {
    Limit(Address),
}

#[contracttype]
#[derive(Clone)]
struct Stored {
    daily: i128,
    per_payment: i128,
    /// Empty, or the one raise that is waiting.
    raise: Vec<PendingLimit>,
    spends: Vec<Spend>,
}

pub fn info(e: &Env, asset: Address) -> Option<LimitInfo> {
    let limit = load(e, asset)?;
    Some(LimitInfo {
        daily: limit.daily,
        per_payment: limit.per_payment,
        spent: window::spent(e, &limit.spends, 1),
    })
}

pub fn pending(e: &Env, asset: Address) -> Option<PendingLimit> {
    load(e, asset)?.raise.first()
}

/// Sets a limit at once. Only for a new account.
pub fn init(e: &Env, limit: AssetLimit) -> Result<(), AccountError> {
    validate(&limit)?;
    let stored = Stored {
        daily: limit.daily,
        per_payment: limit.per_payment,
        raise: Vec::new(e),
        spends: Vec::new(e),
    };
    save(e, limit.asset, &stored);
    Ok(())
}

/// Lowers whatever the new limit lowers now, and leaves the rest to wait.
/// Replaces any raise already waiting.
pub fn set(e: &Env, limit: AssetLimit) -> Result<(), AccountError> {
    validate(&limit)?;
    let AssetLimit {
        asset,
        daily,
        per_payment,
    } = limit;
    let mut stored = load(e, asset.clone()).unwrap_or(Stored {
        daily: 0,
        per_payment: 0,
        raise: Vec::new(e),
        spends: Vec::new(e),
    });
    stored.daily = stored.daily.min(daily);
    stored.per_payment = stored.per_payment.min(per_payment);
    stored.raise = Vec::new(e);
    LimitChanged {
        asset: asset.clone(),
        daily: stored.daily,
        per_payment: stored.per_payment,
    }
    .publish(e);
    if stored.daily < daily || stored.per_payment < per_payment {
        let starts_at = e.ledger().timestamp() + LIMIT_RAISE_DELAY;
        stored.raise.push_back(PendingLimit {
            daily,
            per_payment,
            starts_at,
        });
        LimitRaiseQueued {
            asset: asset.clone(),
            daily,
            per_payment,
            starts_at,
        }
        .publish(e);
    }
    save(e, asset, &stored);
    Ok(())
}

/// What an approval lets leave the account, per asset. An approval for someone
/// else to spend counts in full when it is given.
pub fn outgoing(e: &Env, contexts: &Vec<Context>) -> Result<Map<Address, i128>, AccountError> {
    let account = e.current_contract_address();
    let mut totals = Map::new(e);
    for context in contexts.iter() {
        let Context::Contract(call) = context else {
            continue;
        };
        let amount_at = if call.fn_name == symbol_short!("transfer")
            || call.fn_name == symbol_short!("approve")
        {
            2
        } else if call.fn_name == symbol_short!("burn") {
            1
        } else {
            continue;
        };
        let from = call.args.get(0).map(|v| Address::try_from_val(e, &v));
        if from != Some(Ok(account.clone())) {
            continue;
        }
        let amount = call
            .args
            .get(amount_at)
            .and_then(|v| i128::try_from_val(e, &v).ok())
            .filter(|amount| *amount >= 0)
            .ok_or(AccountError::InvalidAmount)?;
        if amount > 0 {
            let total = totals.get(call.contract.clone()).unwrap_or(0i128);
            let total = total
                .checked_add(amount)
                .ok_or(AccountError::InvalidAmount)?;
            totals.set(call.contract, total);
        }
    }
    Ok(totals)
}

/// Counts one approval against the limits, or refuses it.
pub fn spend(e: &Env, outgoing: &Map<Address, i128>) -> Result<(), AccountError> {
    for (asset, amount) in outgoing.iter() {
        let mut limit = load(e, asset.clone()).ok_or(AccountError::NoLimitForAsset)?;
        if amount > limit.per_payment {
            return Err(AccountError::PaymentCapExceeded);
        }
        if amount > limit.daily - window::spent(e, &limit.spends, 1) {
            return Err(AccountError::DailyLimitExceeded);
        }
        window::record(e, &mut limit.spends, 1, amount);
        save(e, asset, &limit);
    }
    Ok(())
}

fn validate(limit: &AssetLimit) -> Result<(), AccountError> {
    if limit.daily < 0 || limit.per_payment < 0 {
        return Err(AccountError::InvalidAmount);
    }
    if limit.per_payment > limit.daily {
        return Err(AccountError::CapAboveLimit);
    }
    Ok(())
}

/// The limit as it stands now, with a raise applied once its wait is over.
fn load(e: &Env, asset: Address) -> Option<Stored> {
    let mut limit: Stored = e.storage().persistent().get(&LimitKey::Limit(asset))?;
    if let Some(raise) = limit.raise.first() {
        if e.ledger().timestamp() >= raise.starts_at {
            limit.daily = raise.daily;
            limit.per_payment = raise.per_payment;
            limit.raise = Vec::new(e);
        }
    }
    Some(limit)
}

fn save(e: &Env, asset: Address, limit: &Stored) {
    let key = LimitKey::Limit(asset);
    e.storage().persistent().set(&key, limit);
    e.storage().persistent().extend_ttl(
        &key,
        SMART_ACCOUNT_TTL_THRESHOLD,
        SMART_ACCOUNT_EXTEND_AMOUNT,
    );
}
