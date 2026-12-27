import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as ecdsa } from 'node:crypto'
import { chromium } from 'playwright'
import { bytes, struct } from './chain.mjs'

const RP_ID = 'runintent.xyz'
const P256_ORDER = BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551')

/** A browser with Chrome's virtual authenticator, on a stand-in page for our domain. */
export async function openAuthenticator() {
  const browser = await chromium.launch({ channel: 'chrome' })
  const page = await browser.newPage()
  // Answered locally. Nothing is sent to the real site.
  await page.route('**/*', (route) =>
    route.fulfill({ contentType: 'text/html', body: '<title>passkey check</title>' })
  )
  await page.goto(`https://${RP_ID}/`)
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  })

  const passkey = (id, publicKey) => ({
    id,
    publicKey,
    prove: (digest) => sign(page, id, digest),
  })

  return {
    async create(name) {
      const { id, spki } = await page.evaluate(
        async ({ name, rpId }) => {
          const credential = await navigator.credentials.create({
            publicKey: {
              challenge: crypto.getRandomValues(new Uint8Array(32)),
              rp: { id: rpId, name: 'Intent' },
              user: { id: crypto.getRandomValues(new Uint8Array(16)), name, displayName: name },
              pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
              authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
            },
          })
          return {
            id: [...new Uint8Array(credential.rawId)],
            spki: [...new Uint8Array(credential.response.getPublicKey())],
          }
        },
        { name, rpId: RP_ID }
      )
      return passkey(Buffer.from(id), Buffer.from(spki).subarray(-65))
    },

    /** Lets a later run use the same passkey. Virtual, testnet-only keys. */
    async export(key) {
      const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
      const credential = credentials.find((c) => c.credentialId === key.id.toString('base64'))
      return { credential, publicKey: key.publicKey.toString('hex') }
    },

    async import({ credential, publicKey }) {
      await cdp.send('WebAuthn.addCredential', { authenticatorId, credential })
      return passkey(Buffer.from(credential.credentialId, 'base64'), Buffer.from(publicKey, 'hex'))
    },

    close: () => browser.close(),
  }
}

async function sign(page, id, challenge) {
  const result = await page.evaluate(
    async ({ id, challenge, rpId }) => {
      const { response } = await navigator.credentials.get({
        publicKey: {
          challenge: new Uint8Array(challenge),
          rpId,
          allowCredentials: [{ type: 'public-key', id: new Uint8Array(id) }],
          userVerification: 'required',
        },
      })
      return {
        der: [...new Uint8Array(response.signature)],
        authenticatorData: [...new Uint8Array(response.authenticatorData)],
        clientData: [...new Uint8Array(response.clientDataJSON)],
      }
    },
    { id: [...id], challenge: [...challenge], rpId: RP_ID }
  )
  return struct({
    signature: bytes(derToCompact(Buffer.from(result.der))),
    authenticator_data: bytes(Buffer.from(result.authenticatorData)),
    client_data: bytes(Buffer.from(result.clientData)),
  }).toXdr()
}

/** Stands in for the key in a phone's secure chip, which hashes what it signs. */
export function phoneKey(pem) {
  const key = pem
    ? createPrivateKey(pem)
    : generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey
  return {
    publicKey: createPublicKey(key).export({ type: 'spki', format: 'der' }).subarray(-65),
    prove: async (digest) => derToCompact(ecdsa('sha256', digest, key)),
    export: () => key.export({ type: 'pkcs8', format: 'pem' }),
  }
}

/** Passkeys return DER with any S. Stellar takes 64-byte `r || s` with a low S. */
export function derToCompact(der) {
  const integer = (at) => {
    const length = der[at + 1]
    const value = BigInt(`0x${der.subarray(at + 2, at + 2 + length).toString('hex')}`)
    return { value, next: at + 2 + length }
  }
  const r = integer(2)
  const s = integer(r.next)
  const low = s.value > P256_ORDER / 2n ? P256_ORDER - s.value : s.value
  return Buffer.from([r.value, low].map((n) => n.toString(16).padStart(64, '0')).join(''), 'hex')
}
