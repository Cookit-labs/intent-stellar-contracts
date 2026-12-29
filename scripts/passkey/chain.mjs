import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  nativeToScVal,
  rpc,
  xdr,
} from '@stellar/stellar-sdk'

export const server = new rpc.Server('https://soroban-testnet.stellar.org')
export const DEPLOYMENT = new URL('../../deployments/testnet-account.json', import.meta.url)
export const STATE = new URL('./.recovery-state.json', import.meta.url)
export const USDC = new Asset('USDC', 'GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5')
export const USDC_CONTRACT = USDC.contractId(Networks.TESTNET)

const HORIZON = 'https://horizon-testnet.stellar.org'

export function sha256(bytes) {
  return createHash('sha256').update(bytes).digest()
}

export function deployment() {
  return JSON.parse(readFileSync(DEPLOYMENT, 'utf8'))
}

/** A throwaway testnet account that pays the fees. */
export async function sponsor() {
  const key = Keypair.random()
  const response = await fetch(`https://friendbot.stellar.org/?addr=${key.publicKey()}`)
  if (!response.ok) throw new Error(`friendbot: ${response.status}`)
  return key
}

async function build(payer, operation) {
  const source = await server.getAccount(payer.publicKey())
  return new TransactionBuilder(source, { fee: '1000000', networkPassphrase: Networks.TESTNET })
    .addOperation(operation)
    .setTimeout(120)
    .build()
}

/** Asks the network whether it would accept an operation. Needs no account. */
export async function dryRun(operation) {
  const nobody = new Account(Keypair.random().publicKey(), '0')
  return simulate(
    new TransactionBuilder(nobody, { fee: '1000000', networkPassphrase: Networks.TESTNET })
      .addOperation(operation)
      .setTimeout(120)
      .build()
  )
}

/** The network only says an account refused. Its reason is in the events. */
function contractErrors(events) {
  const topics = events.flatMap(({ event }) => event.body.v0.topics)
  const codes = topics.map((topic) => JSON.parse(JSON.stringify(topic)).error?.contract)
  return codes.filter(Number.isInteger).map((code) => `Error(Contract, #${code})`)
}

async function simulate(tx) {
  const result = await server.simulateTransaction(tx)
  if (rpc.Api.isSimulationError(result)) {
    throw new Error(`${result.error} ${contractErrors(result.events).join(' ')}`)
  }
  return result
}

async function send(payer, tx) {
  tx.sign(payer)
  const sent = await server.sendTransaction(tx)
  if (sent.status !== 'PENDING') throw new Error(`not accepted: ${JSON.stringify(sent)}`)
  const result = await server.pollTransaction(sent.hash, { attempts: 40 })
  if (result.status !== 'SUCCESS') throw new Error(`${sent.hash}: ${result.status}`)
  return { hash: sent.hash, value: result.returnValue }
}

export async function submit(payer, operation) {
  const tx = await build(payer, operation)
  return send(payer, rpc.assembleTransaction(tx, await simulate(tx)).build())
}

/** Buys test USDC on Stellar's testnet exchange. */
export async function buyUsdc(payer, amount) {
  const account = await server.getAccount(payer.publicKey())
  const tx = new TransactionBuilder(account, { fee: '10000', networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.changeTrust({ asset: USDC }))
    .addOperation(
      Operation.pathPaymentStrictReceive({
        sendAsset: Asset.native(),
        sendMax: '1000',
        destination: payer.publicKey(),
        destAsset: USDC,
        destAmount: amount,
        path: [],
      })
    )
    .setTimeout(120)
    .build()
  tx.sign(payer)
  const response = await fetch(`${HORIZON}/transactions`, {
    method: 'POST',
    body: new URLSearchParams({ tx: tx.toXDR() }),
  })
  if (!response.ok) throw new Error(`could not buy USDC: ${await response.text()}`)
}

export function struct(fields) {
  return xdr.ScVal.scvMap(
    Object.keys(fields)
      .sort()
      .map((key) => new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(key), val: fields[key] }))
  )
}

/** A call and every call inside it. Each one needs the signer's rule id. */
function countCalls(invocation) {
  return invocation.subInvocations.reduce((sum, inner) => sum + countCalls(inner), 1)
}

/**
 * Calls a contract with the smart account's approval, given by every one of
 * `signers`: each a key and the verifier that checks it.
 *
 * A key does not sign Soroban's payload directly. It signs a digest over the
 * account, that payload and the context rules used, so a signature can't be
 * moved to another account or rule.
 */
export async function callAsAccount({ payer, account, signers, ruleId, contract, fn, args }) {
  const target = new Contract(contract)
  const recorded = await simulate(await build(payer, target.call(fn, ...args)))

  const approve = (calls) => async (_preimage, payload) => {
    const ruleIds = xdr.ScVal.scvVec(Array(calls).fill(xdr.ScVal.scvU32(ruleId)))
    const digest = sha256(
      struct({
        account: address(account),
        context_rule_ids: ruleIds,
        signature_payload: bytes(payload),
      }).toXdr()
    )
    const proofs = []
    for (const { verifier, key } of signers) {
      const signer = xdr.ScVal.scvVec([
        xdr.ScVal.scvSymbol('External'),
        address(verifier),
        bytes(key.publicKey),
      ])
      proofs.push(new xdr.ScMapEntry({ key: signer, val: bytes(await key.prove(digest)) }))
    }
    // The network only accepts a map whose keys are in order.
    proofs.sort((a, b) => Buffer.compare(a.key.toXdr(), b.key.toXdr()))
    return {
      signatureScVal: struct({
        context_rule_ids: ruleIds,
        signers: xdr.ScVal.scvMap(proofs),
      }),
    }
  }
  const auth = await Promise.all(
    recorded.result.auth.map((entry) =>
      authorizeEntry(entry, approve(countCalls(entry.rootInvocation)), recorded.latestLedger + 100, Networks.TESTNET)
    )
  )

  const operation = Operation.invokeContractFunction({ contract, function: fn, args, auth })
  return submit(payer, operation)
}

export async function read(payer, contract, fn, ...args) {
  const result = await simulate(await build(payer, new Contract(contract).call(fn, ...args)))
  return result.result.retval
}

/** An ed25519 key, as an agent's session or recovery by email uses. */
export function ed25519Key() {
  const key = Keypair.random()
  return { publicKey: key.rawPublicKey(), prove: async (digest) => key.sign(digest) }
}

/** One of the contract's recovery keys: `Passkey`, `Email` or `Wallet`. */
export const recoveryKey = (kind, value) => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol(kind), value])
export const CLOUD = xdr.ScVal.scvU32(0)
export const PHONE = xdr.ScVal.scvU32(1)
export const limit = ({ asset, daily, perPayment = daily }) =>
  struct({ asset: address(asset), daily: i128(daily), per_payment: i128(perPayment) })
export const address = (value) => new Address(value).toScVal()
export const bytes = (value) => xdr.ScVal.scvBytes(value)
export const i128 = (value) => nativeToScVal(value, { type: 'i128' })
