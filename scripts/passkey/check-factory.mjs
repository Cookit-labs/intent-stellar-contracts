// Sends USDC to a passkey's address before its account exists, has a stranger
// deploy the account, then spends from it with the passkey.
import assert from 'node:assert/strict'
import { Address, Networks, Operation, scValToNative } from '@stellar/stellar-sdk'
import { accountSalt, predictAddress } from './address.mjs'
import {
  USDC_CONTRACT,
  address,
  buyUsdc,
  bytes,
  callAsAccount,
  deployment,
  i128,
  read,
  sponsor,
  submit,
} from './chain.mjs'
import { openAuthenticator } from './passkey.mjs'

const { factory, verifier } = deployment()
const [payer, stranger] = [await sponsor(), await sponsor()]
const phone = await openAuthenticator()
const passkey = await phone.create('main')
const salt = accountSalt()

const account = predictAddress({
  factory: factory.id,
  publicKey: passkey.publicKey,
  salt,
  networkPassphrase: Networks.TESTNET,
})
const input = [bytes(passkey.publicKey), bytes(salt)]
const onChain = await read(payer, factory.id, 'predict_address', ...input)
assert.equal(Address.fromScVal(onChain).toString(), account)
console.log('address known before deployment', account)

const call = (from, contract, fn, args) =>
  submit(from, Operation.invokeContractFunction({ contract, function: fn, args }))
const balance = async () =>
  scValToNative(await read(payer, USDC_CONTRACT, 'balance', address(account)))

await buyUsdc(payer, '5')
const to = [address(payer.publicKey()), address(account), i128(20_000_000n)]
console.log('sent it 2 USDC', (await call(payer, USDC_CONTRACT, 'transfer', to)).hash)
await assert.rejects(read(payer, account, 'list_signers'))
assert.equal(await balance(), 20_000_000n)

console.log('a stranger deployed it', (await call(stranger, factory.id, 'deploy', input)).hash)
const signers = scValToNative(await read(payer, account, 'list_signers'))
assert.equal(signers.length, 1)
assert.deepEqual(Buffer.from(signers[0].key), passkey.publicKey)

const again = await call(payer, factory.id, 'deploy', input)
assert.equal(Address.fromScVal(again.value).toString(), account)
console.log('deploying again returned the same account', again.hash)

const paid = await callAsAccount({
  payer,
  account,
  verifier: verifier.id,
  key: passkey,
  ruleId: 0,
  contract: USDC_CONTRACT,
  fn: 'transfer',
  args: [address(account), address(payer.publicKey()), i128(10_000_000n)],
})
assert.equal(await balance(), 10_000_000n)
console.log('the passkey sent 1 USDC', paid.hash)
await phone.close()
