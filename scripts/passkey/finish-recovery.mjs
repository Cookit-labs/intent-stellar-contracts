// Finishes the recovery check.mjs started, then proves the new phone can spend
// with the passkey and the lost one can't.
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
import { openAuthenticator, phoneKey } from './passkey.mjs'

const state = JSON.parse(readFileSync(STATE, 'utf8'))
if (new Date(state.readyAt) > new Date()) throw new Error(`Not ready until ${state.readyAt}`)

const { account } = state
const payer = await sponsor()
const { verifier, phoneVerifier } = deployment()
const browser = await openAuthenticator()
const cloud = await browser.import(state.cloud)

const done = await submit(
  payer,
  Operation.invokeContractFunction({ contract: account, function: 'complete_recovery', args: [] })
)
console.log('finished the recovery', done.hash)

// The payer receives the transfer, so it needs to be able to hold USDC.
await buyUsdc(payer, '1')
const spend = (phone) =>
  callAsAccount({
    payer,
    account,
    signers: [
      { verifier: verifier.id, key: cloud },
      { verifier: phoneVerifier.id, key: phoneKey(phone) },
    ],
    ruleId: 0,
    contract: USDC_CONTRACT,
    fn: 'transfer',
    args: [address(account), address(payer.publicKey()), i128(1_000_000n)],
  })
await assert.rejects(spend(state.lostPhone), /Error\(Auth/)
console.log('the lost phone was refused')
console.log('the new phone sent 0.1 USDC', (await spend(state.newPhone)).hash)
await browser.close()
