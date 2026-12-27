use super::*;
use crate::{LimitInfo, PendingLimit, LIMIT_RAISE_DELAY};

impl Setup {
    fn limit(&self) -> LimitInfo {
        self.client().limit(&self.token).unwrap()
    }

    fn pending(&self) -> Option<PendingLimit> {
        self.client().pending_limit(&self.token)
    }

    fn try_set_limit(
        &self,
        asset: &Address,
        daily: i128,
        per_payment: i128,
    ) -> Option<AccountError> {
        let limit = AssetLimit {
            asset: asset.clone(),
            daily,
            per_payment,
        };
        self.sign(&self.main, "set_limit", (limit.clone(),).into_val(&self.e));
        match self.client().try_set_limit(&limit) {
            Ok(_) => None,
            Err(error) => Some(error.unwrap()),
        }
    }

    fn set_limit(&self, daily: i128, per_payment: i128) {
        assert_eq!(self.try_set_limit(&self.token, daily, per_payment), None);
    }

    fn send(&self, amount: i128) -> bool {
        let to = Address::generate(&self.e);
        self.call_token("transfer", self.transfer_args(&to, amount))
    }

    fn call_token(&self, function: &str, args: Vec<Val>) -> bool {
        self.call(&self.token, function, args)
    }

    fn call(&self, contract: &Address, function: &str, args: Vec<Val>) -> bool {
        let entry = self.entry(
            &self.main,
            0,
            contract,
            function,
            args.clone(),
            Tamper::Nothing,
        );
        self.e.set_auths(&[entry]);
        self.e
            .try_invoke_contract::<Val, soroban_sdk::Error>(
                contract,
                &soroban_sdk::Symbol::new(&self.e, function),
                args,
            )
            .is_ok()
    }
}

#[test]
fn a_new_account_starts_with_its_limits() {
    let s = Setup::new();
    assert_eq!(
        s.limit(),
        LimitInfo {
            daily: DAILY,
            per_payment: DAILY,
            spent: 0
        }
    );
}

#[test]
fn spending_stops_at_the_daily_limit() {
    let s = Setup::new();
    assert!(s.send(300));
    assert!(!s.send(201));
    assert!(s.send(200));
    assert!(!s.send(1));
    assert_eq!(s.limit().spent, DAILY);
    assert_eq!(s.balance(), 500);
}

#[test]
fn the_next_day_can_spend_again() {
    let s = Setup::new();
    assert!(s.send(DAILY));
    s.wait(DAY + 3600);
    assert_eq!(s.limit().spent, 0);
    assert!(s.send(DAILY));
}

#[test]
fn no_24_hours_can_pass_the_limit() {
    let s = Setup::new();
    // Spend at the very end of an hour, then try exactly 24 hours later less a second.
    s.wait(3599);
    assert!(s.send(DAILY));
    s.wait(DAY - 1);
    assert!(!s.send(1));
}

#[test]
fn a_payment_keeps_earlier_ones_that_still_count() {
    let s = Setup::new();
    assert!(s.send(300));
    s.wait(DAY);
    assert!(s.send(100));
    assert_eq!(s.limit().spent, 400);
}

#[test]
fn a_refused_payment_does_not_count() {
    let s = Setup::new();
    assert!(!s.send(DAILY + 1));
    assert_eq!(s.limit().spent, 0);
}

#[test]
fn approvals_and_burns_count_too() {
    let s = Setup::new();
    let spender = Address::generate(&s.e);
    let approve = |amount: i128| {
        s.call_token(
            "approve",
            (s.account.clone(), spender.clone(), amount, 1_000u32).into_val(&s.e),
        )
    };
    assert!(!approve(DAILY + 1));
    assert!(approve(200));
    assert!(s.call_token("burn", (s.account.clone(), 100i128).into_val(&s.e)));
    assert_eq!(s.limit().spent, 300);
    assert!(!s.send(201));
    // Taking an approval back spends nothing.
    assert!(approve(0));
    assert_eq!(s.limit().spent, 300);
}

#[test]
fn a_token_without_a_limit_cannot_be_spent() {
    let s = Setup::new();
    let other =
        s.e.register_stellar_asset_contract_v2(Address::generate(&s.e))
            .address();
    s.e.mock_all_auths();
    StellarAssetClient::new(&s.e, &other).mint(&s.account, &1_000);
    let to = Address::generate(&s.e);
    assert!(!s.call(&other, "transfer", s.transfer_args(&to, 1)));
    assert_eq!(s.client().limit(&other), None);

    // Adding one is a raise from nothing, so it waits.
    assert_eq!(s.try_set_limit(&other, 50, 50), None);
    assert!(!s.call(&other, "transfer", s.transfer_args(&to, 1)));
    s.wait(LIMIT_RAISE_DELAY);
    assert!(s.call(&other, "transfer", s.transfer_args(&to, 50)));
}

#[test]
fn limits_are_kept_per_token() {
    let s = Setup::new();
    let other =
        s.e.register_stellar_asset_contract_v2(Address::generate(&s.e))
            .address();
    s.e.mock_all_auths();
    StellarAssetClient::new(&s.e, &other).mint(&s.account, &1_000);
    assert_eq!(s.try_set_limit(&other, 50, 50), None);
    s.wait(LIMIT_RAISE_DELAY);
    let to = Address::generate(&s.e);
    assert!(s.call(&other, "transfer", s.transfer_args(&to, 50)));
    assert!(s.send(DAILY));
}

#[test]
fn a_payment_cannot_pass_the_payment_cap() {
    let s = Setup::new();
    s.set_limit(DAILY, 100);
    assert!(!s.send(101));
    assert!(s.send(100));
    assert!(s.send(100));
}

#[test]
fn lowering_a_limit_is_immediate() {
    let s = Setup::new();
    s.set_limit(100, 100);
    assert!(!s.send(101));
    assert!(s.send(100));
    assert_eq!(s.pending(), None);
}

#[test]
fn raising_a_limit_waits_a_day() {
    let s = Setup::new();
    s.set_limit(800, 800);
    assert!(s.event_names().contains(&"limit_raise_queued".into()));
    assert_eq!(
        s.pending(),
        Some(PendingLimit {
            daily: 800,
            per_payment: 800,
            starts_at: START + LIMIT_RAISE_DELAY
        })
    );
    s.wait(LIMIT_RAISE_DELAY - 1);
    assert!(!s.send(DAILY + 1));
    s.wait(1);
    assert_eq!(s.limit().daily, 800);
    assert_eq!(s.pending(), None);
    assert!(s.send(800));
}

#[test]
fn asking_again_restarts_the_wait() {
    let s = Setup::new();
    s.set_limit(600, 600);
    s.wait(LIMIT_RAISE_DELAY - 1);
    s.set_limit(1_000, 1_000);
    s.wait(1);
    assert!(!s.send(DAILY + 1));
}

#[test]
fn setting_the_current_limit_cancels_a_raise() {
    let s = Setup::new();
    s.set_limit(800, 800);
    s.set_limit(DAILY, DAILY);
    assert_eq!(s.pending(), None);
    s.wait(LIMIT_RAISE_DELAY);
    assert!(!s.send(DAILY + 1));
}

#[test]
fn a_change_that_raises_one_number_and_lowers_the_other_only_lowers_at_once() {
    let s = Setup::new();
    s.set_limit(800, 50);
    assert_eq!(s.limit().daily, DAILY);
    assert_eq!(s.limit().per_payment, 50);
    s.wait(LIMIT_RAISE_DELAY);
    assert_eq!(s.limit().daily, 800);
    assert_eq!(s.limit().per_payment, 50);
}

#[test]
fn the_payment_cap_cannot_be_raised_at_once_by_lowering_the_daily_limit() {
    let s = Setup::new();
    s.set_limit(DAILY, 100);
    s.set_limit(400, 300);
    assert_eq!(s.limit().daily, 400);
    assert_eq!(s.limit().per_payment, 100);
}

#[test]
fn a_nonsense_limit_is_refused() {
    let s = Setup::new();
    let token = s.token.clone();
    assert_eq!(
        s.try_set_limit(&token, 100, 101),
        Some(AccountError::CapAboveLimit)
    );
    assert_eq!(
        s.try_set_limit(&token, -1, -1),
        Some(AccountError::InvalidAmount)
    );
}

#[test]
fn only_the_main_passkey_changes_a_limit() {
    let s = Setup::new();
    let recovery = Passkey::new(2);
    s.add_recovery(&recovery);
    let limit = AssetLimit {
        asset: s.token.clone(),
        daily: 1,
        per_payment: 1,
    };
    for by in [&recovery, &Passkey::new(9)] {
        s.sign(by, "set_limit", (limit.clone(),).into_val(&s.e));
        assert!(s.client().try_set_limit(&limit).is_err());
    }
    assert_eq!(s.limit().daily, DAILY);
}
