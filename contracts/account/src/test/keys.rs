use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contractimpl,
    crypto::Hash,
    symbol_short,
};
use stellar_accounts::smart_account::{get_context_rules_count, SmartAccountError};

use super::{sessions::Agent, *};

/// The key in a phone's secure chip. It hashes what it is given, then signs.
pub struct Phone(SigningKey);

impl Phone {
    fn new(seed: u8) -> Self {
        Self(SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    fn public(&self, e: &Env) -> BytesN<65> {
        Passkey(self.0.clone()).public(e)
    }
}

/// Another person's account, which approves whatever it is asked to.
#[contract]
struct Wallet;

#[contractimpl]
impl CustomAccountInterface for Wallet {
    type Error = SmartAccountError;
    type Signature = ();

    fn __check_auth(
        _e: Env,
        _payload: Hash<32>,
        _signature: (),
        _contexts: Vec<Context>,
    ) -> Result<(), SmartAccountError> {
        Ok(())
    }
}

enum By<'a> {
    Cloud(&'a Passkey),
    Phone(&'a Phone),
    Email(&'a Agent),
}

use By::{Cloud, Email, Phone as Chip};

/// An account with both main keys and one email recovery key.
struct TwoKeys {
    s: Setup,
    phone: Phone,
    email: Agent,
}

fn two_keys() -> TwoKeys {
    let s = Setup::new();
    let email = Agent::new(40);
    let phone = s.turn_on_two_keys(&email);
    TwoKeys { s, phone, email }
}

impl Setup {
    fn proofs(&self, by: &[By], preimage: &AuthDigestPreimage) -> std::vec::Vec<(Signer, Bytes)> {
        let e = &self.e;
        let digest = preimage.digest(e).to_array();
        by.iter()
            .map(|by| match by {
                Cloud(key) => self.prove(key, digest),
                Email(key) => key.prove(self, digest),
                Chip(key) => {
                    let hashed = e.crypto().sha256(&Bytes::from_array(e, &digest)).to_array();
                    let sig: Signature = key.0.sign_prehash(&hashed).unwrap();
                    let sig = sig.normalize_s().unwrap_or(sig);
                    let signer =
                        Signer::External(self.phone_verifier.clone(), key.public(e).into());
                    (signer, Bytes::from_array(e, &sig.to_bytes().into()))
                }
            })
            .collect()
    }

    fn approve(&self, by: &[By], rule: u32, contract: &Address, function: &str, args: Vec<Val>) {
        let root = self.invocation(contract, function, &args, std::vec![]);
        let entry = self.authorize_all(root, &[rule], |preimage| self.proofs(by, preimage));
        self.e.set_auths(&[entry]);
    }

    fn approve_own(&self, by: &[By], rule: u32, function: &str, args: Vec<Val>) {
        self.approve(by, rule, &self.account, function, args);
    }

    fn pays(&self, by: &[By], rule: u32) -> bool {
        let to = Address::generate(&self.e);
        let before = self.balance();
        let args = self.transfer_args(&to, 100);
        self.approve(by, rule, &self.token, "transfer", args);
        let sent = TokenClient::new(&self.e, &self.token)
            .try_transfer(&self.account, &to, &100)
            .is_ok();
        assert_eq!(self.balance(), if sent { before - 100 } else { before });
        sent
    }

    pub fn turn_on_two_keys(&self, email: &Agent) -> Phone {
        let phone = Phone::new(30);
        let key = phone.public(&self.e);
        let recovery = RecoveryKey::Email(email.public(&self.e));
        let args = (key.clone(), recovery.clone()).into_val(&self.e);
        self.approve_own(&[Cloud(&self.main)], 0, "turn_on_two_keys", args);
        self.client().turn_on_two_keys(&key, &recovery);
        phone
    }

    pub fn lose_cloud(&self, phone: &Phone, email: &Agent, new_key: &Passkey) {
        let key = new_key.public(&self.e);
        let rule = self.client().keys().recovery.get_unchecked(0).cloud_lost;
        let args = (MainKey::Cloud, key.clone()).into_val(&self.e);
        self.approve_own(&[Chip(phone), Email(email)], rule, "start_recovery", args);
        self.client().start_recovery(&MainKey::Cloud, &key);
    }
}

impl TwoKeys {
    fn both(&self) -> [By<'_>; 2] {
        [Cloud(&self.s.main), Chip(&self.phone)]
    }

    fn lose_phone(&self, new_key: &Phone) {
        let s = &self.s;
        let key = new_key.public(&s.e);
        let rule = s.client().keys().recovery.get_unchecked(0).phone_lost;
        let args = (MainKey::Phone, key.clone()).into_val(&s.e);
        let by = [Cloud(&s.main), Email(&self.email)];
        s.approve_own(&by, rule, "start_recovery", args);
        s.client().start_recovery(&MainKey::Phone, &key);
    }

    fn try_add(&self, key: &RecoveryKey) -> Option<AccountError> {
        let args = (key.clone(),).into_val(&self.s.e);
        self.s.approve_own(&self.both(), 0, "add_recovery", args);
        let result = self.s.client().try_add_recovery(key);
        result.err().map(|error| error.unwrap())
    }

    fn try_remove(&self, key: &RecoveryKey) -> Option<AccountError> {
        let args = (key.clone(),).into_val(&self.s.e);
        self.s.approve_own(&self.both(), 0, "remove_recovery", args);
        let result = self.s.client().try_remove_recovery(key);
        result.err().map(|error| error.unwrap())
    }

    fn email_key(&self) -> RecoveryKey {
        RecoveryKey::Email(self.email.public(&self.s.e))
    }
}

// One key, then two

#[test]
fn a_new_account_has_only_its_passkey() {
    let s = Setup::new();
    let keys = s.client().keys();
    assert_eq!(keys.cloud, s.main.public(&s.e));
    assert_eq!(keys.phone, None);
    assert_eq!(keys.recovery.len(), 0);
    assert!(s.pays(&[Cloud(&s.main)], 0));
}

#[test]
fn two_keys_pay_together_and_neither_pays_alone() {
    let t = two_keys();
    assert!(t.s.pays(&t.both(), 0));
    assert!(!t.s.pays(&[Cloud(&t.s.main)], 0));
    assert!(!t.s.pays(&[Chip(&t.phone)], 0));
}

#[test]
fn a_wrong_phone_or_passkey_cannot_stand_in() {
    let t = two_keys();
    let (cloud, phone) = (Passkey::new(8), Phone::new(9));
    assert!(!t.s.pays(&[Cloud(&t.s.main), Chip(&phone)], 0));
    assert!(!t.s.pays(&[Cloud(&cloud), Chip(&t.phone)], 0));
}

#[test]
fn a_recovery_key_cannot_replace_either_key_in_a_payment() {
    let t = two_keys();
    let rules = t.s.client().keys().recovery.get_unchecked(0);
    for rule in [0, rules.cloud_lost, rules.phone_lost] {
        assert!(!t.s.pays(&[Email(&t.email)], rule));
        assert!(!t.s.pays(&[Cloud(&t.s.main), Email(&t.email)], rule));
        assert!(!t.s.pays(&[Chip(&t.phone), Email(&t.email)], rule));
    }
}

#[test]
fn turning_on_two_keys_needs_the_passkey_and_happens_once() {
    let s = Setup::new();
    let (key, recovery) = (
        Phone::new(30).public(&s.e),
        RecoveryKey::Email(Agent::new(40).public(&s.e)),
    );
    let args: Vec<Val> = (key.clone(), recovery.clone()).into_val(&s.e);
    let stranger = Passkey::new(9);
    s.approve_own(&[Cloud(&stranger)], 0, "turn_on_two_keys", args);
    assert!(s.client().try_turn_on_two_keys(&key, &recovery).is_err());

    let t = two_keys();
    let (key, recovery) = (
        Phone::new(31).public(&t.s.e),
        RecoveryKey::Email(Agent::new(41).public(&t.s.e)),
    );
    let args = (key.clone(), recovery.clone()).into_val(&t.s.e);
    t.s.approve_own(&t.both(), 0, "turn_on_two_keys", args);
    assert_eq!(
        t.s.client().try_turn_on_two_keys(&key, &recovery),
        Err(Ok(AccountError::TwoKeysAlready))
    );
}

#[test]
fn a_recovery_key_cannot_be_added_before_there_are_two_keys() {
    let s = Setup::new();
    let key = RecoveryKey::Email(Agent::new(40).public(&s.e));
    let args = (key.clone(),).into_val(&s.e);
    s.approve_own(&[Cloud(&s.main)], 0, "add_recovery", args);
    assert_eq!(
        s.client().try_add_recovery(&key),
        Err(Ok(AccountError::OneKeyOnly))
    );
}

#[test]
fn changing_the_account_needs_both_keys() {
    let t = two_keys();
    let s = &t.s;
    let key = RecoveryKey::Email(Agent::new(41).public(&s.e));
    let phone = Phone::new(31).public(&s.e);
    let (agent, terms) = (
        Agent::new(1).public(&s.e),
        s.payment_terms(&Address::generate(&s.e)),
    );
    let rules = s.client().keys().recovery.get_unchecked(0);
    let too_few: [&[By]; 4] = [
        &[Cloud(&s.main)],
        &[Chip(&t.phone)],
        &[Cloud(&s.main), Email(&t.email)],
        &[Chip(&t.phone), Email(&t.email)],
    ];
    for by in too_few {
        for rule in [0, rules.cloud_lost, rules.phone_lost] {
            let args = (key.clone(),).into_val(&s.e);
            s.approve_own(by, rule, "add_recovery", args);
            assert!(s.client().try_add_recovery(&key).is_err());

            let args = (phone.clone(),).into_val(&s.e);
            s.approve_own(by, rule, "replace_phone", args);
            assert!(s.client().try_replace_phone(&phone).is_err());

            let limit = daily_limit(&s.token);
            let args = (limit.clone(),).into_val(&s.e);
            s.approve_own(by, rule, "set_limit", args);
            assert!(s.client().try_set_limit(&limit).is_err());

            let args = (agent.clone(), terms.clone()).into_val(&s.e);
            s.approve_own(by, rule, "grant_session", args);
            assert!(s.client().try_grant_session(&agent, &terms).is_err());
        }
    }
}

// Recovery keys

#[test]
fn recovery_keys_are_capped_and_unique() {
    let t = two_keys();
    let e = &t.s.e;
    assert_eq!(t.try_add(&t.email_key()), Some(AccountError::KeyExists));
    for key in [t.s.main.public(e), t.phone.public(e)] {
        let key = RecoveryKey::Passkey(key);
        assert_eq!(t.try_add(&key), Some(AccountError::KeyExists));
    }
    let malformed = RecoveryKey::Passkey(BytesN::from_array(e, &[2; 65]));
    assert_eq!(t.try_add(&malformed), Some(AccountError::InvalidKey));
    for seed in 1..MAX_RECOVERY_KEYS {
        let key = RecoveryKey::Passkey(Passkey::new(50 + seed as u8).public(e));
        assert_eq!(t.try_add(&key), None);
    }
    let key = RecoveryKey::Passkey(Passkey::new(60).public(e));
    assert_eq!(t.try_add(&key), Some(AccountError::TooManyRecovery));
}

#[test]
fn the_last_recovery_key_stays() {
    let t = two_keys();
    let other = RecoveryKey::Passkey(Passkey::new(50).public(&t.s.e));
    assert_eq!(
        t.try_remove(&t.email_key()),
        Some(AccountError::LastRecoveryKey)
    );
    assert_eq!(t.try_remove(&other), Some(AccountError::KeyNotFound));
    assert_eq!(t.try_add(&other), None);
    assert_eq!(t.try_remove(&t.email_key()), None);
    assert_eq!(t.try_remove(&other), Some(AccountError::LastRecoveryKey));
}

#[test]
fn a_removed_recovery_key_is_useless_and_leaves_no_rules() {
    let t = two_keys();
    let s = &t.s;
    let old = s.client().keys().recovery.get_unchecked(0);
    let other = RecoveryKey::Passkey(Passkey::new(50).public(&s.e));
    t.lose_phone(&Phone::new(31));
    assert_eq!(t.try_add(&other), None);
    assert_eq!(t.try_remove(&t.email_key()), None);
    assert!(s.event_names().contains(&"recovery_cancelled".into()));
    assert_eq!(s.client().pending_recovery(), None);
    let rules =
        s.e.as_contract(&s.account, || get_context_rules_count(&s.e));
    assert_eq!(rules, 3);

    let key = Phone::new(31).public(&s.e);
    let args = (MainKey::Phone, key.clone()).into_val(&s.e);
    let by = [Cloud(&s.main), Email(&t.email)];
    s.approve_own(&by, old.phone_lost, "start_recovery", args);
    assert!(s
        .client()
        .try_start_recovery(&MainKey::Phone, &key)
        .is_err());
}

// Recovery

#[test]
fn a_lost_phone_is_replaced_after_the_delay() {
    let t = two_keys();
    let (s, new) = (&t.s, Phone::new(31));
    t.lose_phone(&new);
    assert!(s.event_names().contains(&"recovery_started".into()));
    s.wait(RECOVERY_DELAY - 1);
    s.e.set_auths(&[]);
    assert_eq!(
        s.client().try_complete_recovery(),
        Err(Ok(AccountError::RecoveryTooEarly))
    );
    assert!(!s.pays(&[Cloud(&s.main), Chip(&new)], 0));
    s.wait(1);
    s.e.set_auths(&[]);
    s.client().complete_recovery();
    assert!(s.pays(&[Cloud(&s.main), Chip(&new)], 0));
    assert!(!s.pays(&t.both(), 0));

    // The new phone can also help replace a lost cloud key, and the old can't.
    let key = Passkey::new(3).public(&s.e);
    let rule = s.client().keys().recovery.get_unchecked(0).cloud_lost;
    let args: Vec<Val> = (MainKey::Cloud, key.clone()).into_val(&s.e);
    let old = [Chip(&t.phone), Email(&t.email)];
    s.approve_own(&old, rule, "start_recovery", args);
    assert!(s
        .client()
        .try_start_recovery(&MainKey::Cloud, &key)
        .is_err());
    s.lose_cloud(&new, &t.email, &Passkey::new(3));
}

#[test]
fn a_lost_cloud_key_is_replaced_after_the_delay() {
    let t = two_keys();
    let (s, new) = (&t.s, Passkey::new(3));
    s.lose_cloud(&t.phone, &t.email, &new);
    s.wait(RECOVERY_DELAY);
    s.e.set_auths(&[]);
    s.client().complete_recovery();
    assert!(s.pays(&[Cloud(&new), Chip(&t.phone)], 0));
    assert!(!s.pays(&t.both(), 0));

    // The new cloud key can also help replace a lost phone.
    let key = Phone::new(31).public(&s.e);
    let rule = s.client().keys().recovery.get_unchecked(0).phone_lost;
    let args = (MainKey::Phone, key.clone()).into_val(&s.e);
    let by = [Cloud(&new), Email(&t.email)];
    s.approve_own(&by, rule, "start_recovery", args);
    s.client().start_recovery(&MainKey::Phone, &key);
}

#[test]
fn a_recovery_needs_the_other_key_and_a_recovery_key() {
    let t = two_keys();
    let s = &t.s;
    let key = Passkey::new(3).public(&s.e);
    let rules = s.client().keys().recovery.get_unchecked(0);
    let refused = |by: &[By], rule: u32, lost: MainKey| {
        let args = (lost, key.clone()).into_val(&s.e);
        s.approve_own(by, rule, "start_recovery", args);
        s.client().try_start_recovery(&lost, &key).is_err()
    };
    let (cloud, phone, email) = (|| Cloud(&s.main), || Chip(&t.phone), || Email(&t.email));
    for lost in [MainKey::Cloud, MainKey::Phone] {
        for rule in [0, rules.cloud_lost, rules.phone_lost] {
            assert!(refused(&[email()], rule, lost));
            assert!(refused(&[cloud()], rule, lost));
            assert!(refused(&[phone()], rule, lost));
            assert!(refused(&[cloud(), phone()], rule, lost));
        }
    }
    // Nor may a key replace itself.
    assert!(refused(
        &[cloud(), email()],
        rules.phone_lost,
        MainKey::Cloud
    ));
    assert!(refused(
        &[phone(), email()],
        rules.cloud_lost,
        MainKey::Phone
    ));
    assert_eq!(s.client().pending_recovery(), None);
}

#[test]
fn both_keys_cancel_a_recovery_and_nothing_less_does() {
    let t = two_keys();
    let s = &t.s;
    t.lose_phone(&Phone::new(31));
    let rules = s.client().keys().recovery.get_unchecked(0);
    let too_few: [&[By]; 3] = [
        &[Cloud(&s.main)],
        &[Chip(&t.phone)],
        &[Cloud(&s.main), Email(&t.email)],
    ];
    for by in too_few {
        for rule in [0, rules.phone_lost] {
            s.approve_own(by, rule, "cancel_recovery", Vec::new(&s.e));
            assert!(s.client().try_cancel_recovery().is_err());
        }
    }
    s.approve_own(&t.both(), 0, "cancel_recovery", Vec::new(&s.e));
    s.client().cancel_recovery();
    assert!(s.event_names().contains(&"recovery_cancelled".into()));
    s.wait(RECOVERY_DELAY);
    assert_eq!(
        s.client().try_complete_recovery(),
        Err(Ok(AccountError::NoRecovery))
    );
    assert!(s.pays(&t.both(), 0));
}

#[test]
fn one_recovery_runs_at_a_time_and_its_key_is_taken() {
    let t = two_keys();
    let s = &t.s;
    let new = Passkey::new(3);
    s.lose_cloud(&t.phone, &t.email, &new);
    let incoming = RecoveryKey::Passkey(new.public(&s.e));
    assert_eq!(t.try_add(&incoming), Some(AccountError::KeyExists));

    let key = Phone::new(31).public(&s.e);
    let rule = s.client().keys().recovery.get_unchecked(0).phone_lost;
    let args = (MainKey::Phone, key.clone()).into_val(&s.e);
    let by = [Cloud(&s.main), Email(&t.email)];
    s.approve_own(&by, rule, "start_recovery", args);
    assert_eq!(
        s.client().try_start_recovery(&MainKey::Phone, &key),
        Err(Ok(AccountError::RecoveryPending))
    );
}

#[test]
fn moving_to_a_new_phone_is_immediate_and_cancels_a_recovery() {
    let t = two_keys();
    let (s, new) = (&t.s, Phone::new(31));
    s.lose_cloud(&t.phone, &t.email, &Passkey::new(3));
    let key = new.public(&s.e);
    let args = (key.clone(),).into_val(&s.e);
    s.approve_own(&t.both(), 0, "replace_phone", args);
    s.client().replace_phone(&key);
    assert_eq!(s.client().pending_recovery(), None);
    assert!(s.pays(&[Cloud(&s.main), Chip(&new)], 0));
    assert!(!s.pays(&t.both(), 0));
}

/// The wallet approves in an entry of its own, naming what the account signs.
#[test]
fn another_wallet_can_be_the_recovery_key() {
    let t = two_keys();
    let s = &t.s;
    let wallet = s.e.register(Wallet, ());
    assert_eq!(t.try_add(&RecoveryKey::Wallet(wallet.clone())), None);

    let key = Phone::new(31).public(&s.e);
    let rule = s.client().keys().recovery.get_unchecked(1).phone_lost;
    let args: Vec<Val> = (MainKey::Phone, key.clone()).into_val(&s.e);
    let root = s.invocation(&s.account, "start_recovery", &args, std::vec![]);
    let asked = core::cell::RefCell::new(None);
    let entry = s.authorize_all(root, &[rule], |preimage| {
        let mut proofs = s.proofs(&[Cloud(&s.main)], preimage);
        proofs.push((Signer::Delegated(wallet.clone()), Bytes::new(&s.e)));
        asked.replace(Some(preimage.clone()));
        proofs
    });
    s.e.set_auths(core::slice::from_ref(&entry));
    assert!(s
        .client()
        .try_start_recovery(&MainKey::Phone, &key)
        .is_err());

    let asked: Vec<Val> = (asked.take().unwrap(),).into_val(&s.e);
    let approval = SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
            address: (&wallet).into(),
            nonce: 1,
            signature_expiration_ledger: s.e.ledger().sequence() + 100,
            signature: ScVal::Void,
        }),
        root_invocation: s.invocation(&s.account, "__check_auth", &asked, std::vec![]),
    };
    s.e.set_auths(&[entry, approval]);
    s.client().start_recovery(&MainKey::Phone, &key);
}

#[test]
fn an_agent_still_pays_after_two_keys_are_on() {
    let t = two_keys();
    let s = &t.s;
    let (agent, payee) = (Agent::new(1), Address::generate(&s.e));
    let (key, terms) = (agent.public(&s.e), s.payment_terms(&payee));
    let args = (key.clone(), terms.clone()).into_val(&s.e);
    s.approve_own(&t.both(), 0, "grant_session", args);
    s.client().grant_session(&key, &terms);

    let rule = s.client().list_sessions().get_unchecked(0).rule_id;
    let args: Vec<Val> = (s.account.clone(), payee.clone(), 10i128).into_val(&s.e);
    s.approve(&[Email(&agent)], rule, &s.token, "transfer", args.clone());
    let transfer = symbol_short!("transfer");
    s.e.invoke_contract::<Val>(&s.token, &transfer, args);
    assert_eq!(s.balance(), 990);
}
