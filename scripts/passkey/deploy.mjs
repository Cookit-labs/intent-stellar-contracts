// Uploads the account code and deploys the factory on testnet.
//
//   npm run deploy -- <folder with the wasm files> <commit they were built from>
//   npm run deploy -- <folder with the wasm files> --dry-run
//
// Use the `wasm` artifact from CI: only a Linux build matches the README's steps.
// The verifiers are kept while their code is unchanged, so accounts already
// opened and new ones share them.
import { randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { Address, Asset, Networks, Operation, xdr } from '@stellar/stellar-sdk'
import {
  DEPLOYMENT,
  USDC_CONTRACT,
  address,
  bytes,
  deployment,
  dryRun,
  limit,
  sha256,
  sponsor,
  submit,
} from './chain.mjs'

// What every new account may send in 24 hours until its owner changes it.
// Both assets have 7 decimals.
const LIMITS = [
  { asset: USDC_CONTRACT, daily: 500_0000000n },
  { asset: Asset.native().contractId(Networks.TESTNET), daily: 2000_0000000n },
]

const [folder, commit] = process.argv.slice(2)
if (!folder || !/^([0-9a-f]{40}|--dry-run)$/.test(commit ?? '')) {
  throw new Error('usage: npm run deploy -- <folder> <full commit hash | --dry-run>')
}
const code = Object.fromEntries(
  ['account', 'webauthn_verifier', 'phone_verifier', 'session_verifier', 'factory'].map((name) => {
    const wasm = readFileSync(join(folder, `intent_${name}.wasm`))
    return [name, { wasm, hash: sha256(wasm) }]
  })
)
const upload = ({ wasm }) => Operation.uploadContractWasm({ wasm })

if (commit === '--dry-run') {
  for (const [name, contract] of Object.entries(code)) {
    await dryRun(upload(contract))
    console.log(name, contract.hash.toString('hex'), 'would be accepted')
  }
  process.exit()
}

const payer = await sponsor()
const create = async ({ hash }, constructorArgs) => {
  const { value } = await submit(
    payer,
    Operation.createCustomContract({
      address: new Address(payer.publicKey()),
      wasmHash: hash,
      salt: randomBytes(32),
      constructorArgs,
    })
  )
  return { id: Address.fromScVal(value).toString(), wasmHash: hash.toString('hex') }
}

for (const contract of Object.values(code)) await submit(payer, upload(contract))
const keep = async (deployed, contract) =>
  deployed?.wasmHash === contract.hash.toString('hex') ? deployed : create(contract, [])
const current = deployment()
const verifier = await keep(current.verifier, code.webauthn_verifier)
const phoneVerifier = await keep(current.phoneVerifier, code.phone_verifier)
const sessionVerifier = await keep(current.sessionVerifier, code.session_verifier)
const factory = await create(code.factory, [
  bytes(code.account.hash),
  address(verifier.id),
  address(phoneVerifier.id),
  address(sessionVerifier.id),
  xdr.ScVal.scvVec(LIMITS.map(limit)),
])

const record = {
  network: 'testnet',
  commit,
  deployedAt: new Date().toISOString(),
  factory,
  verifier,
  phoneVerifier,
  sessionVerifier,
  account: { wasmHash: code.account.hash.toString('hex') },
}
writeFileSync(DEPLOYMENT, `${JSON.stringify(record, null, 2)}\n`)
console.log(record)
