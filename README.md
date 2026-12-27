# intent-stellar-contracts

Soroban escrow and settlement for [Intent](https://github.com/Cookit-labs/Intent)
on Stellar.

The Stellar counterpart to
[intent-core-contracts](https://github.com/Cookit-labs/intent-core-contracts),
which targets Arc. Same security model, different platform.

**Status:** escrow, settlement, and the agent registry are implemented, tested,
and deployed to Stellar testnet.

**The passkey smart account** is the account behind the mobile neobank, opened
with Face ID or a fingerprint instead of a seed phrase. It runs on testnet and
is unaudited. See [Smart account](#smart-account). Today the app in
[Cookit-labs/Intent](https://github.com/Cookit-labs/Intent) builds its
transactions against existing Stellar protocols and does not call the escrow
contracts below.

## Why this exists

Every product document states that agents never custody user funds. These
contracts are what makes that true rather than asserted: user capital sits in
escrow, agents receive permission to execute within stated bounds, and a
violating execution reverts.

Intent runs on multiple chains, with one backend coordinating them. The chain
layer is what differs; the auction, scoring, and reputation are shared.

## Smart account

`contracts/account` is one user's account. `contracts/webauthn-verifier` checks
passkey signatures for all of them. Signature checking and rule storage come
from OpenZeppelin's `stellar-accounts`, pinned to 0.8.0.

| Passkey | How many | Can do |
|---------|----------|--------|
| Main | exactly 1 | Spend, add and remove recovery passkeys, cancel a recovery |
| Recovery | 0 to 3 | Start a recovery, and nothing else |

Intent holds no key to any account.

**Recovery.** A recovery passkey calls `start_recovery` with the new main
passkey. After 48 hours anyone can call `complete_recovery`, which swaps the old
main passkey for the new one in a single step. Until then the main passkey keeps
working and can call `cancel_recovery`. Removing a recovery passkey also cancels
a pending recovery, since that passkey may have started it.

**What a passkey signs.** Not Soroban's payload directly. It signs
`sha256(XDR({ account, context_rule_ids, signature_payload }))`, so a signature
can't be moved to another account or another rule. `list_signers` returns the
`rule_id` each passkey must name. `scripts/passkey/chain.mjs` is a working client.
Signatures must be 64-byte `r || s` with a low S.

**Holding USDC.** A contract account needs no trustline. The testnet check sends
USDC straight to a new account.

**Addresses and opening an account.** `contracts/factory` opens accounts at
addresses known in advance, so a user can receive money first and pay for the
deployment as part of their first transaction.

- `predict_address(key, salt)` gives the address.
  `scripts/passkey/address.mjs` computes the same one without the network, and
  both are tested against the same 100 random passkeys.
- `deploy(key, salt)` opens the account, or returns it if it is already open.
- The address is derived from the factory and `sha256(key || salt)`, where the
  salt is `sha256("intent.smart-account.v1" || u32_be(index))` and `index` is 0
  for a user's first account. **This must never change**, because money may be
  waiting at an address nobody has deployed yet.
- Anyone can deploy anyone's account. It makes no difference who does: its only
  owner is the passkey the address was made from.
- **The factory has no admin and its account code is fixed.** The address doesn't
  depend on that code, so whoever could change it could take the money waiting at
  every address not yet deployed. New account code means a new factory, which
  gives different addresses. Keep the old one for the addresses it already gave out.

**Storage.** Entries live for 30 days and are extended each time the account
signs. An account left idle for longer is archived, not lost: it has to be
restored before its next use.

**Not here yet:** spending limits and agent sessions
([#7](https://github.com/Cookit-labs/intent-stellar-contracts/issues/7)) and code
upgrades. A deployed account can't change its code.

### On testnet

[`deployments/testnet-account.json`](deployments/testnet-account.json) has the
ids of the factory and the verifier, the three wasm hashes and the commit they
were built from. The hashes
are for a **Linux x86-64** build: Rust's output depends on the machine it is
compiled on, and the same source gives the account a different hash on Windows.
To reproduce them, check out that commit on Linux and run
`stellar contract build` with Stellar CLI 27.1.0. The Rust version is pinned in
`rust-toolchain.toml`. CI does this whenever the file changes.

To redeploy, download the `wasm` artifact from a CI run and pass its folder and
commit: `npm run deploy -- <folder> <commit>`.

The live check creates passkeys with Chrome's virtual authenticator, sends USDC
and starts a recovery. It needs Google Chrome:

```bash
cd scripts/passkey
npm install
npm run check
npm run check-factory     # receives USDC before the account exists, then spends it
npm run finish-recovery   # 48 hours later
```

### Threat model

| Attacker has | Can | Can't |
|--------------|-----|-------|
| The phone, locked | Nothing | Sign without a face, fingerprint or device PIN. The contract refuses a passkey used without one |
| The phone, and can unlock it | Spend everything, since there is no spending limit until #7. Cancel the owner's recovery, or add a recovery passkey of their own and take the account over after 48 hours | Take the account over any sooner |
| A recovery passkey | Start a recovery | Spend, or finish while the owner still has the main passkey and cancels within 48 hours |
| A recovery passkey, and the owner has lost the main one | Take the account after 48 hours | Do it sooner |
| Intent's backend | Refuse service, or build a misleading transaction and ask the user to sign it | Move funds, add a passkey or finish a recovery early. Nothing happens without a passkey |
| Nothing but the account's address or public key | Deploy the account early, which gives it to its owner. Finish a recovery whose 48 hours have passed, which only installs the passkey already chosen | Anything else |

**After a recovery, review the recovery passkeys.** They all survive it, so one
added by a thief could start another recovery.

**Check a public key before registering it.** The contract checks its length and
prefix, not that the point is on the P-256 curve. A malformed recovery passkey
never works, and a malformed new main passkey locks spending until another
recovery. Clients must validate the key first.

Two more things the contract does not check, following OpenZeppelin: the website or
app that asked for the signature (origin and RP ID), and the passkey's signature
counter. The phone enforces the first. Soroban's nonces prevent replay without
the second.

If the main passkey and every recovery passkey are lost, the funds are lost.

## Deployed contracts

Escrow, settlement and registry on Stellar testnet. Machine-readable copy in
[`deployments/testnet.json`](deployments/testnet.json). These were built with
`soroban-sdk` 23, so their hashes don't match a build of the current source.

| Contract | Id |
|----------|-----|
| Escrow | `CBQSLZJWLIWTDVQ2KA2CTVBTHIPQS5XNSDZIIU7HG6MEYX2N6O6IXRH3` |
| Settlement | `CAEJRTJHXNTFG3JEW3H72BQZEIYX5EHEGZTXGX576V6U6KGPL4RG4FAR` |
| Registry | `CBSEAQ75OOJ6I6Q7JK2JSIQOUOCHAZEEJLN4EUZDEPK2DQA5EBDAWYCJ` |

Network passphrase: `Test SDF Network ; September 2015`

The deployment file records a **WASM hash per contract**. A contract id says
which address to call, not which code answers; with the hash, a deployment can
be verified against this source rather than trusted.

Redeploying:

```bash
./scripts/deploy.sh testnet deployer
```

**SDF resets testnet periodically**, and every id above becomes invalid when it
happens. Re-running the script is the recovery path — that is why deployment is
a script rather than a list of commands in a README. Each contract binds to its
counterparties once and cannot be repointed, so all three must be redeployed
together.

## The asset, and trustlines

The escrow is asset-agnostic: `deposit` takes a token contract address, so it
works with any Stellar Asset Contract. In practice that is **USDC**, and on
Stellar USDC is an *issued asset*, not a native balance.

That distinction has no Arc equivalent and is the single biggest semantic
difference between the two chains:

- **Holding USDC requires a trustline to the issuer.** An account without one
  cannot hold the asset at all, and its balance reads as zero — which at the
  contract level is indistinguishable from an account that simply has none.
- Circle's testnet issuer is
  `GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5` (home domain
  `centre.io`). Testnet carries many unrelated self-issued assets also coded
  `USDC`, so **pin the issuer** — a test against the wrong one proves nothing.
- XLM is native and needs no trustline. It pays fees and reserves.

The escrow checks the depositor's balance before attempting the transfer, so a
missing trustline surfaces as a typed `InsufficientBalance` rather than a panic
from inside the token contract. `can_deposit` exposes the same check as a
read-only call, so the dapp can tell a user *why* a deposit would fail and offer
to create the trustline — a one-transaction fix, but only if the user is told
rather than shown a bare rejection.

**What is not enforced on-chain:** issuer authorisation flags. If an issuer
enables `AUTH_REQUIRED` and has not authorised the escrow, a transfer fails
inside the token contract. The Soroban test harness offers no way to enable that
flag on a locally registered asset, so it cannot be covered by a test here and
is deliberately left to integration testing against a real network.

## Setup

```bash
git clone https://github.com/Cookit-labs/intent-stellar-contracts
cd intent-stellar-contracts
stellar contract build  # compile to WASM
cargo test              # native tests, fast
```

Requires Rust (version pinned in `rust-toolchain.toml`) and the [Stellar CLI](https://developers.stellar.org/docs/tools/cli).
The `wasm32v1-none` target is pinned there too.

## Testing

```bash
stellar contract build
cargo test --workspace
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check
```

Build first: the factory's tests deploy the account's wasm.

**`cargo test` runs natively, not on-chain.** It exercises contract logic
through Soroban's test environment, which is faithful for logic but does not
prove the contract deploys. `stellar contract build` is the check that catches
a contract compiling for the host and not for the chain, and CI runs both.

## How Soroban differs from the Arc implementation

Worth reading before porting anything across, because these are platform
differences rather than design choices.

**No implicit caller.** Solidity has `msg.sender`; Soroban does not. Every
address that must consent to an operation calls `require_auth()` explicitly. A
missing `require_auth` is not a warning — it means anyone can name someone else
as depositor and move their tokens.

**No native value transfer.** There is no `msg.value` or `payable`. Tokens move
through a token client, and the contract must be authorised to pull them.

**Storage is rented and can be archived.** Entries have a time-to-live that
must be extended or the entry disappears. An escrow whose entry expired while
holding funds would strand them, so `deposit` extends TTL to 30 days — well
past any plausible refund deadline.

**Errors are enum variants, not reverts.** A `#[contracterror]` enum returns
typed errors rather than reverting with a reason string, which makes them
cheaper to match on from a client.

## Security model

Identical in shape to the Arc contracts:

- **Escrow holds funds** from deposit until settlement or expiry
- **Only the settlement contract may release**, bound once at initialisation and
  not rotatable — a rotatable settlement address would make whoever can rotate
  it the real custodian
- **Refund is permissionless after the deadline**, and always pays the recorded
  depositor rather than the caller, so opening it up cannot redirect money
- **Status is consumed before any transfer**, so a re-entrant call finds an
  intent that is no longer funded

Every guard is mutation-tested: removed or inverted, with the suite required to
fail. That shows the tests notice a missing guard. It does not show the guards
are the right set — these contracts are unaudited.

## Layout

```
contracts/account/            Smart account opened with a passkey
contracts/factory/            Opens smart accounts at addresses known in advance
contracts/webauthn-verifier/  Passkey signature checks, shared by all accounts
contracts/escrow/             Custody
contracts/settlement/         Pays the winning agent and records the outcome
contracts/registry/           Agents and their reputation
scripts/passkey/              Testnet deployment and live check for the account
```

## Related

- [intent-core-contracts](https://github.com/Cookit-labs/intent-core-contracts) — Arc contracts
- [Backend](https://github.com/Cookit-labs/Backend) — Go marketplace backend
- [Intent-Agent](https://github.com/Cookit-labs/Intent-Agent) — Python agent service
- [Intent](https://github.com/Cookit-labs/Intent) — frontend
