// Uploads the account code and deploys the shared passkey verifier on testnet.
//
//   npm run deploy -- <folder with the wasm files> <commit they were built from>
//
// Use the `wasm` artifact from CI: only a Linux build matches the README's steps.
import { randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { Address, Operation } from '@stellar/stellar-sdk'
import { DEPLOYMENT, sha256, sponsor, submit } from './chain.mjs'

const [folder, commit] = process.argv.slice(2)
if (!folder || !/^[0-9a-f]{40}$/.test(commit ?? '')) {
  throw new Error('usage: npm run deploy -- <folder> <full commit hash>')
}
const wasm = (name) => readFileSync(join(folder, `${name}.wasm`))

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
  commit,
  deployedAt: new Date().toISOString(),
  verifier: { id: Address.fromScVal(value).toString(), wasmHash: sha256(verifier).toString('hex') },
  account: { wasmHash: sha256(account).toString('hex') },
}
writeFileSync(DEPLOYMENT, `${JSON.stringify(record, null, 2)}\n`)
console.log(record)
