// Finishes the recovery check.mjs started, then proves the new passkey can
// spend and the old one can't.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { Operation } from '@stellar/stellar-sdk'
import {
  STATE,
  USDC_CONTRACT,
  address,
  buyUsdc,
  callAsAccount,
  deployment,
  i128,
  sponsor,
  submit,
} from './chain.mjs'
import { openAuthenticator } from './passkey.mjs'

const state = JSON.parse(readFileSync(STATE, 'utf8'))
if (new Date(state.readyAt) > new Date()) throw new Error(`Not ready until ${state.readyAt}`)

const { account } = state
const payer = await sponsor()
const phone = await openAuthenticator()
const [main, newMain] = [await phone.import(state.main), await phone.import(state.newMain)]

const done = await submit(
  payer,
  Operation.invokeContractFunction({ contract: account, function: 'complete_recovery', args: [] })
)
console.log('finished the recovery', done.hash)

// The payer receives the transfer, so it needs to be able to hold USDC.
await buyUsdc(payer, '1')
const spend = (passkey) =>
  callAsAccount({
    payer,
    account,
    verifier: deployment().verifier.id,
    key: passkey,
    ruleId: 0,
    contract: USDC_CONTRACT,
    fn: 'transfer',
    args: [address(account), address(payer.publicKey()), i128(1_000_000n)],
  })
await assert.rejects(spend(main), /Error\(Auth/)
console.log('the old passkey was refused')
console.log('the new passkey sent 0.1 USDC', (await spend(newMain)).hash)
await phone.close()
