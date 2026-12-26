// Uploads the account code and deploys the shared passkey verifier on testnet.
// Run `stellar contract build` first.
import { randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { Address, Operation } from '@stellar/stellar-sdk'
import { DEPLOYMENT, sha256, sponsor, submit } from './chain.mjs'

const wasm = (name) =>
  readFileSync(new URL(`../../target/wasm32v1-none/release/${name}.wasm`, import.meta.url))

const payer = await sponsor()
const account = wasm('intent_account')
const verifier = wasm('intent_webauthn_verifier')

await submit(payer, Operation.uploadContractWasm({ wasm: account }))
await submit(payer, Operation.uploadContractWasm({ wasm: verifier }))
const { value } = await submit(
  payer,
  Operation.createCustomContract({
    address: new Address(payer.publicKey()),
    wasmHash: sha256(verifier),
    salt: randomBytes(32),
  })
)

const record = {
  network: 'testnet',
  deployedAt: new Date().toISOString(),
  verifier: { id: Address.fromScVal(value).toString(), wasmHash: sha256(verifier).toString('hex') },
  account: { wasmHash: sha256(account).toString('hex') },
}
writeFileSync(DEPLOYMENT, `${JSON.stringify(record, null, 2)}\n`)
console.log(record)
