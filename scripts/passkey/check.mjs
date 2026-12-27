// Opens an account with a real passkey on testnet, sends USDC from it, and
// starts a recovery. Finish the recovery 48 hours later with
// `npm run finish-recovery`.
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { writeFileSync } from 'node:fs'
import { Address, Operation, scValToNative, xdr } from '@stellar/stellar-sdk'
import {
  STATE,
  USDC_CONTRACT,
  address,
  buyUsdc,
  bytes,
  callAsAccount,
  deployment,
  i128,
  limit,
  read,
  sponsor,
  submit,
} from './chain.mjs'
import { openAuthenticator } from './passkey.mjs'

const { verifier, sessionVerifier, account: code } = deployment()
const payer = await sponsor()
const phone = await openAuthenticator()
const [main, recovery, newMain] = [
  await phone.create('main'),
  await phone.create('recovery'),
  await phone.create('new main'),
]

const created = await submit(
  payer,
  Operation.createCustomContract({
    address: new Address(payer.publicKey()),
    wasmHash: Buffer.from(code.wasmHash, 'hex'),
    salt: randomBytes(32),
    constructorArgs: [
      address(verifier.id),
      address(sessionVerifier.id),
      bytes(main.publicKey),
      xdr.ScVal.scvVec([limit({ asset: USDC_CONTRACT, daily: 100_000_000n })]),
    ],
  })
)
const account = Address.fromScVal(created.value).toString()
console.log('account', account)

const balance = async () =>
  scValToNative(await read(payer, USDC_CONTRACT, 'balance', address(account)))
const as = (key, ruleId, contract, fn, args) =>
  callAsAccount({ payer, account, verifier: verifier.id, key, ruleId, contract, fn, args })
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

const paid = await as(main, 0, USDC_CONTRACT, 'transfer', transfer)
assert.equal(await balance(), 10_000_000n)
console.log('sent 1 USDC with the main passkey', paid.hash)

const added = await as(main, 0, account, 'add_signer', [bytes(recovery.publicKey)])
console.log('added a recovery passkey', added.hash)
const signers = scValToNative(await read(payer, account, 'list_signers'))
const ruleId = signers[1].rule_id

await assert.rejects(as(recovery, ruleId, USDC_CONTRACT, 'transfer', transfer), /Error\(Auth/)
await assert.rejects(as(recovery, 0, USDC_CONTRACT, 'transfer', transfer), /Error\(Auth/)
assert.equal(await balance(), 10_000_000n)
console.log('the recovery passkey was refused a transfer')

const started = await as(recovery, ruleId, account, 'start_recovery', [bytes(newMain.publicKey)])
console.log('started a recovery', started.hash)
await assert.rejects(read(payer, account, 'complete_recovery'), /Error\(Contract, #8\)/)
console.log('finishing it early was refused')

const pending = scValToNative(await read(payer, account, 'pending_recovery'))
const readyAt = new Date(Number(pending.ready_at) * 1000).toISOString()
writeFileSync(
  STATE,
  JSON.stringify(
    { account, readyAt, main: await phone.export(main), newMain: await phone.export(newMain) },
    null,
    2
  )
)
console.log('run `npm run finish-recovery` after', readyAt)
await phone.close()
