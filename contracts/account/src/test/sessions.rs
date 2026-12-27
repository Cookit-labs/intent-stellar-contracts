use ed25519_dalek::{Signer as _, SigningKey as SessionSigningKey};
use soroban_sdk::{
    auth::{Context, ContractContext},
    contract, contractimpl, map, symbol_short, Symbol,
};

use super::*;
use crate::{Scope, Session, SessionTerms, MAX_SCOPES, MAX_SESSIONS, MAX_SESSION_SECONDS};

/// Takes the first token of the path from `to`, as an exchange would.
#[contract]
struct Exchange;

#[contractimpl]
impl Exchange {
    pub fn swap(e: &Env, amount: i128, _min: i128, path: Vec<Address>, to: Address) {
        to.require_auth();
        let token = TokenClient::new(e, &path.get_unchecked(0));
        token.transfer(&to, e.current_contract_address(), &amount);
    }
}

struct Agent(SessionSigningKey);

impl Agent {
    fn new(seed: u8) -> Self {
        Self(SessionSigningKey::from_bytes(&[seed; 32]))
    }

    fn public(&self, e: &Env) -> BytesN<32> {
        BytesN::from_array(e, &self.0.verifying_key().to_bytes())
    }

    fn prove(&self, s: &Setup, digest: [u8; 32]) -> (Signer, Bytes) {
        let signer = Signer::External(s.session_verifier.clone(), self.public(&s.e).into());
        let signature = self.0.sign(&digest).to_bytes();
        (signer, Bytes::from_array(&s.e, &signature))
    }
}

struct Swap {
    amount: i128,
    path: Vec<Address>,
    to: Address,
}

impl Setup {
    /// Pays `to` up to 50 at a time, 80 a day.
    fn payment_terms(&self, to: &Address) -> SessionTerms {
        SessionTerms {
            asset: self.token.clone(),
            scope: vec![
                &self.e,
                Scope {
                    contract: self.token.clone(),
                    function: symbol_short!("transfer"),
                    pins: map![&self.e, (1, to.to_val())],
                },
            ],
            per_call: 50,
            per_day: 80,
            per_period: None,
            period_days: 0,
            total: None,
            expires_at: START + 30 * DAY,
        }
    }

    fn swap_terms(&self, exchange: &Address, path: &Vec<Address>) -> SessionTerms {
        SessionTerms {
            scope: vec![
                &self.e,
                Scope {
                    contract: exchange.clone(),
                    function: symbol_short!("swap"),
                    pins: map![&self.e, (2, path.to_val())],
                },
            ],
            ..self.payment_terms(exchange)
        }
    }

    fn try_grant(&self, agent: &Agent, terms: &SessionTerms) -> Option<AccountError> {
        let key = agent.public(&self.e);
        self.sign(
            &self.main,
            "grant_session",
            (key.clone(), terms.clone()).into_val(&self.e),
        );
        match self.client().try_grant_session(&key, terms) {
            Ok(_) => None,
            Err(error) => Some(error.unwrap()),
        }
    }

    fn grant(&self, agent: &Agent, terms: &SessionTerms) {
        assert_eq!(self.try_grant(agent, terms), None);
    }

    fn session(&self, agent: &Agent) -> Session {
        let key = agent.public(&self.e);
        let sessions = self.client().list_sessions();
        let found = sessions.iter().find(|s| s.key == key);
        found.unwrap()
    }

    fn agent_auth(
        &self,
        agent: &Agent,
        rule_id: u32,
        root: SorobanAuthorizedInvocation,
        contexts: usize,
    ) {
        let entry = self.authorize(root, &std::vec![rule_id; contexts], |digest| {
            agent.prove(self, digest)
        });
        self.e.set_auths(&[entry]);
    }

    fn agent_calls(
        &self,
        agent: &Agent,
        rule_id: u32,
        contract: &Address,
        function: &str,
        args: Vec<Val>,
    ) -> bool {
        let root = self.invocation(contract, function, &args, std::vec![]);
        self.agent_auth(agent, rule_id, root, 1);
        self.e
            .try_invoke_contract::<Val, soroban_sdk::Error>(
                contract,
                &Symbol::new(&self.e, function),
                args,
            )
            .is_ok()
    }

    fn agent_pays(&self, agent: &Agent, to: &Address, amount: i128) -> bool {
        let rule_id = self.session(agent).rule_id;
        let args = self.transfer_args(to, amount);
        self.agent_calls(agent, rule_id, &self.token, "transfer", args)
    }

    fn agent_swaps(&self, agent: &Agent, exchange: &Address, swap: &Swap) -> bool {
        let transfer = self.invocation(
            &swap.path.get_unchecked(0),
            "transfer",
            &(swap.to.clone(), exchange.clone(), swap.amount).into_val(&self.e),
            std::vec![],
        );
        let args: Vec<Val> =
            (swap.amount, 0i128, swap.path.clone(), swap.to.clone()).into_val(&self.e);
        let root = self.invocation(exchange, "swap", &args, std::vec![transfer]);
        self.agent_auth(agent, self.session(agent).rule_id, root, 2);
        ExchangeClient::new(&self.e, exchange)
            .try_swap(&swap.amount, &0, &swap.path, &swap.to)
            .is_ok()
    }
}

struct Paying {
    s: Setup,
    agent: Agent,
    payee: Address,
}

fn paying() -> Paying {
    let s = Setup::new();
    let agent = Agent::new(1);
    let payee = Address::generate(&s.e);
    s.grant(&agent, &s.payment_terms(&payee));
    Paying { s, agent, payee }
}

struct Swapping {
    s: Setup,
    agent: Agent,
    exchange: Address,
    path: Vec<Address>,
}

fn swapping() -> Swapping {
    let s = Setup::new();
    let agent = Agent::new(1);
    let exchange = s.e.register(Exchange, ());
    let path = vec![&s.e, s.token.clone(), Address::generate(&s.e)];
    s.grant(&agent, &s.swap_terms(&exchange, &path));
    Swapping {
        s,
        agent,
        exchange,
        path,
    }
}

// Payments

#[test]
fn an_agent_pays_the_agreed_recipient_without_the_passkey() {
    let Paying { s, agent, payee } = paying();
    assert!(s.agent_pays(&agent, &payee, 50));
    assert!(s.event_names().contains(&"session_used".into()));
    assert_eq!(s.balance(), 950);
    assert_eq!(s.session(&agent).spent_total, 50);
}

#[test]
fn an_agent_cannot_pay_anyone_else() {
    let Paying { s, agent, .. } = paying();
    assert!(!s.agent_pays(&agent, &Address::generate(&s.e), 1));
}

#[test]
fn an_agent_cannot_pass_its_cap_for_one_call() {
    let Paying { s, agent, payee } = paying();
    assert!(!s.agent_pays(&agent, &payee, 51));
}

#[test]
fn an_agent_cannot_pass_its_daily_cap() {
    let Paying { s, agent, payee } = paying();
    assert!(s.agent_pays(&agent, &payee, 50));
    assert!(!s.agent_pays(&agent, &payee, 31));
    assert!(s.agent_pays(&agent, &payee, 30));
    s.wait(DAY + 3600);
    assert!(s.agent_pays(&agent, &payee, 50));
}

#[test]
fn an_agent_cannot_pass_its_period_cap() {
    let s = Setup::new();
    let (agent, payee) = (Agent::new(1), Address::generate(&s.e));
    let terms = SessionTerms {
        per_period: Some(60),
        period_days: 7,
        ..s.payment_terms(&payee)
    };
    s.grant(&agent, &terms);
    assert!(s.agent_pays(&agent, &payee, 50));
    s.wait(2 * DAY);
    assert!(!s.agent_pays(&agent, &payee, 11));
    assert!(s.agent_pays(&agent, &payee, 10));
    // The first payment leaves the window, the second is still in it.
    s.wait(5 * DAY + 7 * 3600);
    assert_eq!(s.session(&agent).spent_period, 10);
    assert!(s.agent_pays(&agent, &payee, 50));
    assert!(!s.agent_pays(&agent, &payee, 1));
}

#[test]
fn an_agent_cannot_pass_its_total_cap() {
    let s = Setup::new();
    let (agent, payee) = (Agent::new(1), Address::generate(&s.e));
    let terms = SessionTerms {
        total: Some(70),
        ..s.payment_terms(&payee)
    };
    s.grant(&agent, &terms);
    assert!(s.agent_pays(&agent, &payee, 50));
    s.wait(10 * DAY);
    assert!(!s.agent_pays(&agent, &payee, 21));
    assert!(s.agent_pays(&agent, &payee, 20));
}

#[test]
fn many_small_payments_are_all_counted() {
    let s = Setup::new();
    let (agent, payee) = (Agent::new(1), Address::generate(&s.e));
    let terms = SessionTerms {
        per_call: 1,
        per_period: Some(40),
        period_days: 30,
        ..s.payment_terms(&payee)
    };
    s.grant(&agent, &terms);
    for _ in 0..40 {
        assert!(s.agent_pays(&agent, &payee, 1));
        s.wait(3600);
    }
    assert!(!s.agent_pays(&agent, &payee, 1));
}

#[test]
fn an_agents_payments_count_against_the_accounts_daily_limit() {
    let Paying { s, agent, payee } = paying();
    let to = Address::generate(&s.e);
    let args = s.transfer_args(&to, DAILY - 10);
    let entry = s.entry(&s.main, 0, &s.token, "transfer", args, Tamper::Nothing);
    s.e.set_auths(&[entry]);
    TokenClient::new(&s.e, &s.token).transfer(&s.account, &to, &(DAILY - 10));

    assert!(!s.agent_pays(&agent, &payee, 11));
    assert!(s.agent_pays(&agent, &payee, 10));
}

// Swaps

#[test]
fn an_agent_swaps_on_the_agreed_exchange() {
    let Swapping {
        s,
        agent,
        exchange,
        path,
    } = swapping();
    let to = s.account.clone();
    let swap = |amount| Swap {
        amount,
        path: path.clone(),
        to: to.clone(),
    };
    assert!(s.agent_swaps(&agent, &exchange, &swap(50)));
    assert_eq!(s.balance(), 950);
    assert!(!s.agent_swaps(&agent, &exchange, &swap(31)));
}

#[test]
fn an_agent_cannot_send_what_it_swaps_to_someone_else() {
    let s = Setup::new();
    let agent = Agent::new(1);
    let exchange = s.e.register(Exchange, ());
    let path = vec![&s.e, s.token.clone()];
    s.grant(&agent, &s.swap_terms(&exchange, &path));
    // The receiver was not agreed, so only the account itself is accepted.
    let args: Vec<Val> = (10i128, 0i128, path, Address::generate(&s.e)).into_val(&s.e);
    assert!(!check_auth_alone(&s, &agent, &exchange, args));
}

fn call(contract: &Address, function: &str, args: Vec<Val>) -> Context {
    Context::Contract(ContractContext {
        contract: contract.clone(),
        fn_name: Symbol::new(contract.env(), function),
        args,
    })
}

/// Runs `__check_auth` alone, whatever the called contracts would do. Every
/// signer in `prove` signs.
fn check_auth(
    s: &Setup,
    rule_ids: &[u32],
    prove: impl FnOnce([u8; 32]) -> std::vec::Vec<(Signer, Bytes)>,
    contexts: &[Context],
) -> bool {
    let payload = BytesN::from_array(&s.e, &[7; 32]);
    let context_rule_ids = Vec::from_slice(&s.e, rule_ids);
    let digest = AuthDigestPreimage {
        account: s.account.clone(),
        signature_payload: payload.clone(),
        context_rule_ids: context_rule_ids.clone(),
    }
    .digest(&s.e)
    .to_array();
    let mut signers = Map::new(&s.e);
    for (signer, proof) in prove(digest) {
        signers.set(signer, proof);
    }
    let auth = AuthPayload {
        signers,
        context_rule_ids,
    };
    s.e.try_invoke_contract_check_auth::<soroban_sdk::Error>(
        &s.account,
        &payload,
        auth.into_val(&s.e),
        &Vec::from_slice(&s.e, contexts),
    )
    .is_ok()
}

fn agent_may(s: &Setup, agent: &Agent, contexts: &[Context]) -> bool {
    let rule_ids = std::vec![s.session(agent).rule_id; contexts.len()];
    check_auth(
        s,
        &rule_ids,
        |digest| std::vec![agent.prove(s, digest)],
        contexts,
    )
}

fn check_auth_alone(s: &Setup, agent: &Agent, contract: &Address, args: Vec<Val>) -> bool {
    agent_may(s, agent, &[call(contract, "swap", args)])
}

#[test]
fn a_swap_sent_to_the_account_itself_is_accepted() {
    let Swapping {
        s,
        agent,
        exchange,
        path,
    } = swapping();
    let args = (10i128, 0i128, path, s.account.clone()).into_val(&s.e);
    assert!(check_auth_alone(&s, &agent, &exchange, args));
}

#[test]
fn an_agent_cannot_swap_on_another_exchange() {
    let w = swapping();
    let args = (10i128, 0i128, w.path.clone(), w.s.account.clone()).into_val(&w.s.e);
    let other = w.s.e.register(Exchange, ());
    assert!(!check_auth_alone(&w.s, &w.agent, &other, args));
}

#[test]
fn an_agent_cannot_change_the_route() {
    let Swapping {
        s, agent, exchange, ..
    } = swapping();
    let path = vec![&s.e, s.token.clone(), Address::generate(&s.e)];
    let args = (10i128, 0i128, path, s.account.clone()).into_val(&s.e);
    assert!(!check_auth_alone(&s, &agent, &exchange, args));
}

#[test]
fn a_route_that_was_not_agreed_is_refused_even_if_the_grant_left_it_open() {
    let s = Setup::new();
    let agent = Agent::new(1);
    let exchange = s.e.register(Exchange, ());
    let path = vec![&s.e, s.token.clone()];
    let mut terms = s.swap_terms(&exchange, &path);
    let mut scope = terms.scope.get_unchecked(0);
    scope.pins = Map::new(&s.e);
    terms.scope.set(0, scope);
    s.grant(&agent, &terms);
    let args = (10i128, 0i128, path, s.account.clone()).into_val(&s.e);
    assert!(!check_auth_alone(&s, &agent, &exchange, args));
}

#[test]
fn a_swap_session_cannot_make_a_bare_transfer() {
    let Swapping {
        s, agent, exchange, ..
    } = swapping();
    // Even to the exchange, where anyone could then collect it.
    assert!(!s.agent_pays(&agent, &exchange, 1));
}

#[test]
fn a_swap_cannot_move_another_token() {
    let s = Setup::new();
    let agent = Agent::new(1);
    let exchange = s.e.register(Exchange, ());
    let other =
        s.e.register_stellar_asset_contract_v2(Address::generate(&s.e))
            .address();
    s.e.mock_all_auths();
    StellarAssetClient::new(&s.e, &other).mint(&s.account, &100);
    let path = vec![&s.e, other.clone()];
    s.grant(&agent, &s.swap_terms(&exchange, &path));
    let to = s.account.clone();
    let amount = 1;
    assert!(!s.agent_swaps(&agent, &exchange, &Swap { amount, path, to }));
}

#[test]
fn everything_one_swap_moves_is_counted_together() {
    let w = swapping();
    let s = &w.s;
    let swap = call(
        &w.exchange,
        "swap",
        (10i128, 0i128, w.path.clone(), s.account.clone()).into_val(&s.e),
    );
    let pay = |amount| call(&s.token, "transfer", s.transfer_args(&w.exchange, amount));
    assert!(!agent_may(s, &w.agent, &[swap.clone(), pay(30), pay(21)]));
    assert!(agent_may(s, &w.agent, &[swap, pay(30), pay(20)]));
    assert_eq!(s.session(&w.agent).spent_total, 50);
}

#[test]
fn a_swap_may_only_transfer_the_sessions_asset() {
    let w = swapping();
    let s = &w.s;
    let swap = call(
        &w.exchange,
        "swap",
        (10i128, 0i128, w.path.clone(), s.account.clone()).into_val(&s.e),
    );
    let stranger = Address::generate(&s.e);
    let inside = [
        call(
            &s.token,
            "approve",
            (s.account.clone(), stranger.clone(), 1i128, 1_000u32).into_val(&s.e),
        ),
        call(&s.token, "mint", (stranger.clone(), 1i128).into_val(&s.e)),
        call(
            &stranger,
            "transfer",
            (stranger.clone(), 1i128).into_val(&s.e),
        ),
    ];
    for inner in inside {
        assert!(!agent_may(s, &w.agent, &[swap.clone(), inner]));
    }
}

// Scope

#[test]
fn a_payment_cannot_carry_another_payment() {
    let Paying { s, agent, payee } = paying();
    let pay = |to| call(&s.token, "transfer", s.transfer_args(to, 1));
    assert!(agent_may(&s, &agent, &[pay(&payee)]));
    let stranger = Address::generate(&s.e);
    assert!(!agent_may(&s, &agent, &[pay(&payee), pay(&stranger)]));
}

#[test]
fn a_session_cannot_move_a_second_asset_even_if_granted() {
    let s = Setup::new();
    let (agent, payee) = (Agent::new(1), Address::generate(&s.e));
    let other = Address::generate(&s.e);
    let limit = AssetLimit {
        asset: other.clone(),
        daily: 50,
        per_payment: 50,
    };
    s.sign(&s.main, "set_limit", (limit.clone(),).into_val(&s.e));
    s.client().set_limit(&limit);
    s.wait(DAY);
    let mut terms = s.payment_terms(&payee);
    let mut scope = terms.scope.get_unchecked(0);
    scope.contract = other.clone();
    terms.scope.set(0, scope);
    s.grant(&agent, &terms);
    let pay = call(&other, "transfer", s.transfer_args(&payee, 1));
    assert!(!agent_may(&s, &agent, &[pay]));
}

#[test]
fn a_call_missing_a_pinned_argument_is_refused() {
    let w = swapping();
    let args = (10i128, 0i128).into_val(&w.s.e);
    assert!(!check_auth_alone(&w.s, &w.agent, &w.exchange, args));
}

#[test]
fn a_session_and_the_passkey_cannot_approve_one_transaction_together() {
    let w = swapping();
    let s = &w.s;
    let swap = call(
        &w.exchange,
        "swap",
        (10i128, 0i128, w.path.clone(), s.account.clone()).into_val(&s.e),
    );
    let pay = call(&s.token, "transfer", s.transfer_args(&w.exchange, 1));
    let session = s.session(&w.agent).rule_id;
    for rule_ids in [[session, 0], [0, session]] {
        let both = |digest| std::vec![w.agent.prove(s, digest), s.prove(&s.main, digest)];
        assert!(!check_auth(
            s,
            &rule_ids,
            both,
            &[swap.clone(), pay.clone()]
        ));
    }
}

#[test]
fn an_agent_cannot_call_another_function_or_contract() {
    let Paying { s, agent, payee } = paying();
    let rule_id = s.session(&agent).rule_id;
    let approve = (s.account.clone(), payee.clone(), 1i128, 1_000u32).into_val(&s.e);
    assert!(!s.agent_calls(&agent, rule_id, &s.token, "approve", approve));

    let other =
        s.e.register_stellar_asset_contract_v2(Address::generate(&s.e))
            .address();
    s.e.mock_all_auths();
    StellarAssetClient::new(&s.e, &other).mint(&s.account, &100);
    let args = s.transfer_args(&payee, 1);
    assert!(!s.agent_calls(&agent, rule_id, &other, "transfer", args));
}

#[test]
fn an_agent_cannot_change_the_account() {
    let Paying { s, agent, .. } = paying();
    let rule_id = s.session(&agent).rule_id;
    let key = Passkey::new(5).public(&s.e);
    let limit = AssetLimit {
        asset: s.token.clone(),
        daily: 1,
        per_payment: 1,
    };
    let other = Agent::new(2).public(&s.e);
    let calls: [(&str, Vec<Val>); 6] = [
        ("add_signer", (key.clone(),).into_val(&s.e)),
        ("start_recovery", (key,).into_val(&s.e)),
        ("cancel_recovery", Vec::new(&s.e)),
        ("set_limit", (limit,).into_val(&s.e)),
        (
            "grant_session",
            (other, s.payment_terms(&s.token)).into_val(&s.e),
        ),
        ("revoke_session", (agent.public(&s.e),).into_val(&s.e)),
    ];
    for (function, args) in calls {
        assert!(!s.agent_calls(&agent, rule_id, &s.account, function, args));
    }
    assert_eq!(s.client().list_signers().len(), 1);
    assert_eq!(s.client().list_sessions().len(), 1);
}

#[test]
fn an_agent_cannot_use_another_rule() {
    let Paying { s, agent, payee } = paying();
    let args = s.transfer_args(&payee, 1);
    assert!(!s.agent_calls(&agent, 0, &s.token, "transfer", args.clone()));

    // Nor can another key use this session.
    let rule_id = s.session(&agent).rule_id;
    assert!(!s.agent_calls(&Agent::new(9), rule_id, &s.token, "transfer", args));
}

// Ending a session

#[test]
fn a_session_stops_at_its_expiry() {
    let Paying { s, agent, payee } = paying();
    s.wait(30 * DAY - 1);
    assert!(s.agent_pays(&agent, &payee, 1));
    s.wait(1);
    assert!(!s.agent_pays(&agent, &payee, 1));
}

#[test]
fn a_revoked_session_stops_at_once() {
    let Paying { s, agent, payee } = paying();
    let rule_id = s.session(&agent).rule_id;
    let key = agent.public(&s.e);
    s.sign(&s.main, "revoke_session", (key.clone(),).into_val(&s.e));
    s.client().revoke_session(&key);
    assert!(s.event_names().contains(&"session_revoked".into()));
    assert_eq!(s.client().list_sessions().len(), 0);
    let rules = s.e.as_contract(&s.account, || {
        stellar_accounts::smart_account::get_context_rules_count(&s.e)
    });
    assert_eq!(rules, 1);
    let args = s.transfer_args(&payee, 1);
    assert!(!s.agent_calls(&agent, rule_id, &s.token, "transfer", args));
    assert!(s.client().try_revoke_session(&key).is_err());
}

#[test]
fn only_an_expired_session_can_be_cleared_by_anyone() {
    let Paying { s, agent, .. } = paying();
    let key = agent.public(&s.e);
    s.e.set_auths(&[]);
    assert!(s.client().try_revoke_session(&key).is_err());
    s.wait(30 * DAY);
    s.client().revoke_session(&key);
    assert_eq!(s.client().list_sessions().len(), 0);
}

#[test]
fn a_recovery_ends_every_session() {
    let Paying { s, agent, payee } = paying();
    s.grant(&Agent::new(2), &s.payment_terms(&payee));
    let rule_id = s.session(&agent).rule_id;
    let recovery = Passkey::new(2);
    s.add_recovery(&recovery);
    s.start_recovery(&recovery, &Passkey::new(3));
    s.wait(RECOVERY_DELAY);
    s.client().complete_recovery();
    assert_eq!(s.client().list_sessions().len(), 0);
    let args = s.transfer_args(&payee, 1);
    assert!(!s.agent_calls(&agent, rule_id, &s.token, "transfer", args));
}

// Granting

#[test]
fn only_the_main_passkey_grants_a_session() {
    let s = Setup::new();
    let recovery = Passkey::new(2);
    s.add_recovery(&recovery);
    let terms = s.payment_terms(&Address::generate(&s.e));
    let key = Agent::new(1).public(&s.e);
    let args: Vec<Val> = (key.clone(), terms.clone()).into_val(&s.e);
    s.sign(&recovery, "grant_session", args);
    assert!(s.client().try_grant_session(&key, &terms).is_err());
    assert_eq!(s.client().list_sessions().len(), 0);
}

#[test]
fn a_key_has_one_session() {
    let Paying { s, agent, payee } = paying();
    assert_eq!(
        s.try_grant(&agent, &s.payment_terms(&payee)),
        Some(AccountError::SessionExists)
    );
}

#[test]
fn sessions_are_capped() {
    let s = Setup::new();
    let terms = s.payment_terms(&Address::generate(&s.e));
    for i in 0..MAX_SESSIONS {
        s.grant(&Agent::new(10 + i as u8), &terms);
    }
    assert_eq!(
        s.try_grant(&Agent::new(99), &terms),
        Some(AccountError::TooManySessions)
    );
}

#[test]
fn unsafe_or_nonsense_terms_are_refused() {
    let s = Setup::new();
    let payee = Address::generate(&s.e);
    let good = s.payment_terms(&payee);
    let scope = good.scope.get_unchecked(0);
    let scoped = |scope: Scope| SessionTerms {
        scope: vec![&s.e, scope],
        ..good.clone()
    };
    let bad = [
        // A payment with no agreed recipient.
        scoped(Scope {
            pins: Map::new(&s.e),
            ..scope.clone()
        }),
        // Letting someone else spend.
        scoped(Scope {
            function: symbol_short!("approve"),
            ..scope.clone()
        }),
        // The account itself.
        scoped(Scope {
            contract: s.account.clone(),
            function: Symbol::new(&s.e, "add_signer"),
            ..scope.clone()
        }),
        SessionTerms {
            scope: Vec::new(&s.e),
            ..good.clone()
        },
        SessionTerms {
            scope: Vec::from_iter(&s.e, (0..=MAX_SCOPES).map(|_| scope.clone())),
            ..good.clone()
        },
        SessionTerms {
            period_days: 7,
            ..good.clone()
        },
        SessionTerms {
            per_call: 0,
            ..good.clone()
        },
        SessionTerms {
            per_call: 81,
            ..good.clone()
        },
        SessionTerms {
            total: Some(49),
            ..good.clone()
        },
        SessionTerms {
            per_period: Some(80),
            period_days: 0,
            ..good.clone()
        },
        SessionTerms {
            per_period: Some(80),
            period_days: 181,
            ..good.clone()
        },
        SessionTerms {
            per_period: Some(49),
            period_days: 7,
            ..good.clone()
        },
        SessionTerms {
            expires_at: START,
            ..good.clone()
        },
        SessionTerms {
            expires_at: START + MAX_SESSION_SECONDS + 1,
            ..good.clone()
        },
    ];
    for (i, terms) in bad.iter().enumerate() {
        assert_eq!(
            s.try_grant(&Agent::new(1), terms),
            Some(AccountError::InvalidSession),
            "terms {i}"
        );
    }
}
