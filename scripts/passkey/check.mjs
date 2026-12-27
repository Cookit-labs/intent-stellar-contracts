// Opens an account with a real passkey on testnet, adds a phone key and an email
// recovery key, sends USDC with both main keys, and starts a recovery for a lost
// phone. Finish the recovery 48 hours later with `npm run finish-recovery`.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { Address, Operation, scValToNative, xdr } from '@stellar/stellar-sdk'
import {
  PHONE,
  STATE,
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
  submit,
} from './chain.mjs'
import { openAuthenticator, phoneKey } from './passkey.mjs'

const { verifier, phoneVerifier, sessionVerifier, account: code } = deployment()
const payer = await sponsor()
const browser = await openAuthenticator()
const passkey = await browser.create('main')
const [phone, newPhone] = [phoneKey(), phoneKey()]
const cloud = { verifier: verifier.id, key: passkey }
const onPhone = { verifier: phoneVerifier.id, key: phone }
const email = { verifier: sessionVerifier.id, key: ed25519Key() }

const created = await submit(
  payer,
  Operation.createCustomContract({
    address: new Address(payer.publicKey()),
    wasmHash: Buffer.from(code.wasmHash, 'hex'),
    salt: randomBytes(32),
    constructorArgs: [
      address(verifier.id),
      address(phoneVerifier.id),
      address(sessionVerifier.id),
      bytes(passkey.publicKey),
      xdr.ScVal.scvVec([limit({ asset: USDC_CONTRACT, daily: 100_000_000n })]),
    ],
  })
)
const account = Address.fromScVal(created.value).toString()
console.log('account', account)

const balance = async () =>
  scValToNative(await read(payer, USDC_CONTRACT, 'balance', address(account)))
const as = (signers, ruleId, contract, fn, args) =>
  callAsAccount({ payer, account, signers, ruleId, contract, fn, args })
const transfer = [address(account), address(payer.publicKey()), i128(10_000_000n)]

await buyUsdc(payer, '5')
await submit(
  payer,
  Operation.invokeContractFunction({
    contract: USDC_CONTRACT,
    function: 'transfer',
    args: [address(payer.publicKey()), address(account), i128(20_000_000n)],
  })
)
assert.equal(await balance(), 20_000_000n)

const turnedOn = await as([cloud], 0, account, 'turn_on_two_keys', [
  bytes(phone.publicKey),
  recoveryKey('Email', bytes(email.key.publicKey)),
])
console.log('turned on two keys, with recovery by email', turnedOn.hash)
const { rule_id: ruleId, recovery } = scValToNative(await read(payer, account, 'keys'))
const phoneLost = recovery[0].phone_lost

const refused = {
  'the passkey alone': [[cloud], ruleId],
  'the phone alone': [[onPhone], ruleId],
  'the email key alone': [[email], ruleId],
  'the passkey with the email key': [[cloud, email], ruleId],
  'the passkey with the email key, as a recovery': [[cloud, email], phoneLost],
}
for (const [who, [signers, rule]] of Object.entries(refused)) {
  await assert.rejects(as(signers, rule, USDC_CONTRACT, 'transfer', transfer), /Error\(Auth/)
  console.log(`${who}: refused a transfer`)
}
assert.equal(await balance(), 20_000_000n)

const paid = await as([cloud, onPhone], ruleId, USDC_CONTRACT, 'transfer', transfer)
assert.equal(await balance(), 10_000_000n)
console.log('the passkey and the phone sent 1 USDC', paid.hash)

const replacement = [PHONE, bytes(newPhone.publicKey)]
await assert.rejects(as([email], phoneLost, account, 'start_recovery', replacement), /Error\(Auth/)
console.log('the email key alone: refused a recovery')
const started = await as([cloud, email], phoneLost, account, 'start_recovery', replacement)
console.log('the passkey and the email key started a recovery', started.hash)
await assert.rejects(read(payer, account, 'complete_recovery'), /Error\(Contract, #8\)/)
console.log('finishing it early was refused')

const pending = scValToNative(await read(payer, account, 'pending_recovery'))
const readyAt = new Date(Number(pending.ready_at) * 1000).toISOString()
writeFileSync(
  STATE,
  JSON.stringify(
    {
      account,
      readyAt,
      cloud: await browser.export(passkey),
      lostPhone: phone.export(),
      newPhone: newPhone.export(),
    },
    null,
    2
  )
)
console.log('run `npm run finish-recovery` after', readyAt)
await browser.close()
