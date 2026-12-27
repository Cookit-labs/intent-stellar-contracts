//! Spending within a rolling window of whole days.
//!
//! A window is cut into 24 slots, so one of a day has slots of an hour. A slot
//! counts until the whole of it is older than the window. Spending is
//! therefore held for up to one slot too long and never let go early, and at
//! most 25 slots are ever stored.

use soroban_sdk::{contracttype, Env, Vec};

const HOUR: u64 = 60 * 60;
const SLOTS: u64 = 24;

#[contracttype]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
    pub slot: u64,
    pub amount: i128,
}

fn current_slot(e: &Env, days: u32) -> u64 {
    e.ledger().timestamp() / (u64::from(days) * HOUR)
}

/// What still counts towards the last `days` days.
pub fn spent(e: &Env, spends: &Vec<Spend>, days: u32) -> i128 {
    let now = current_slot(e, days);
    spends
        .iter()
        .filter(|s| s.slot + SLOTS >= now)
        .map(|s| s.amount)
        .sum()
}

/// Adds `amount` and forgets what no longer counts.
pub fn record(e: &Env, spends: &mut Vec<Spend>, days: u32, amount: i128) {
    let now = current_slot(e, days);
    while spends.first().is_some_and(|s| s.slot + SLOTS < now) {
        spends.pop_front();
    }
    match spends.last() {
        Some(last) if last.slot == now => {
            let amount = last.amount + amount;
            spends.set(spends.len() - 1, Spend { slot: now, amount });
        }
        _ => spends.push_back(Spend { slot: now, amount }),
    }
}
