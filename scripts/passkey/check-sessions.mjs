// Lets an agent pay one bill from a passkey account on testnet, and checks that
// it can do nothing past its terms. The passkey is used only to grant and revoke.
import assert from 'node:assert/strict'
import { Address, Operation, nativeToScVal, scValToNative, xdr } from '@stellar/stellar-sdk'
import { accountSalt } from './address.mjs'
import {
  USDC_CONTRACT,
  address,
  buyUsdc,
  bytes,
  callAsAccount,
  deployment,
  ed25519Key,
  i128,
  limit,
  read,
  recoveryKey,
  sponsor,
  struct,
  submit,
} from './chain.mjs'
import { openAuthenticator } from './passkey.mjs'

const USDC = 10_000_000n
const REFUSED = {
  // The cap per payment equals the daily limit here, and is checked first.
  dailyLimit: /Error\(Contract, #13\)/,
  revoked: /Error\(Contract, #9\)/,
  scope: /Error\(Contract, #20\)/,
  callCap: /Error\(Contract, #21\)/,
  dailyCap: /Error\(Contract, #22\)/,
}

const { factory, verifier, sessionVerifier } = deployment()
const payer = await sponsor()
const phone = await openAuthenticator()
const [passkey, another] = [await phone.create('main'), await phone.create('another')]

const invoke = (contract, fn, args) =>
  submit(payer, Operation.invokeContractFunction({ contract, function: fn, args }))
const opened = await invoke(factory.id, 'deploy', [bytes(passkey.publicKey), bytes(accountSalt())])
const account = Address.fromScVal(opened.value).toString()
console.log('account', account)

await buyUsdc(payer, '5')
await invoke(USDC_CONTRACT, 'transfer', [
  address(payer.publicKey()),
  address(account),
  i128(5n * USDC),
])

const byPasskey = (contract, fn, args) =>
  callAsAccount({
    payer,
    account,
    signers: [{ verifier: verifier.id, key: passkey }],
    ruleId: 0,
    contract,
    fn,
    args,
  })
const to = (recipient, amount) => [address(account), address(recipient), i128(amount)]
const balance = async () =>
  scValToNative(await read(payer, USDC_CONTRACT, 'balance', address(account)))

const lower = limit({ asset: USDC_CONTRACT, daily: 3n * USDC })
console.log('lowered the daily limit to 3 USDC', (await byPasskey(account, 'set_limit', [lower])).hash)
await assert.rejects(
  byPasskey(USDC_CONTRACT, 'transfer', to(payer.publicKey(), 3n * USDC + 1n)),
  REFUSED.dailyLimit
)
console.log('the passkey was refused one unit over it')

const agent = ed25519Key()
const payee = payer.publicKey()
const terms = struct({
  asset: address(USDC_CONTRACT),
  scope: xdr.ScVal.scvVec([
    struct({
      contract: address(USDC_CONTRACT),
      function: xdr.ScVal.scvSymbol('transfer'),
      pins: xdr.ScVal.scvMap([
        new xdr.ScMapEntry({ key: xdr.ScVal.scvU32(1), val: address(payee) }),
      ]),
    }),
  ]),
  per_call: i128(USDC),
  per_day: i128(2n * USDC - 1n),
  per_period: xdr.ScVal.scvVoid(),
  period_days: xdr.ScVal.scvU32(0),
  total: xdr.ScVal.scvVoid(),
  expires_at: nativeToScVal(BigInt(Math.floor(Date.now() / 1000) + 3600), { type: 'u64' }),
})
const granted = await byPasskey(account, 'grant_session', [bytes(agent.publicKey), terms])
console.log('the passkey granted a session', granted.hash)
const [session] = scValToNative(await read(payer, account, 'list_sessions'))

const byAgent = (contract, fn, args) =>
  callAsAccount({
    payer,
    account,
    signers: [{ verifier: sessionVerifier.id, key: agent }],
    ruleId: session.rule_id,
    contract,
    fn,
    args,
  })
const pay = (recipient, amount) => byAgent(USDC_CONTRACT, 'transfer', to(recipient, amount))

await assert.rejects(pay(payee, USDC + 1n), REFUSED.callCap)
console.log('the agent was refused one unit over its cap')
// A contract, since it can receive USDC without a trustline.
await assert.rejects(pay(factory.id, 1n), REFUSED.scope)
console.log('the agent was refused another recipient')

const paid = await pay(payee, USDC)
assert.equal(await balance(), 4n * USDC)
console.log('the agent paid 1 USDC, its whole cap', paid.hash)

await assert.rejects(pay(payee, USDC), REFUSED.dailyCap)
console.log('the agent was refused one unit over its daily cap')
const takeover = [bytes(another.publicKey), recoveryKey('Email', bytes(agent.publicKey))]
await assert.rejects(byAgent(account, 'turn_on_two_keys', takeover), REFUSED.scope)
console.log('the agent was refused adding keys of its own')

const revoked = await byPasskey(account, 'revoke_session', [bytes(agent.publicKey)])
await assert.rejects(pay(payee, 1n), REFUSED.revoked)
assert.equal(await balance(), 4n * USDC)
console.log('the session was revoked and stopped working', revoked.hash)
await phone.close()
