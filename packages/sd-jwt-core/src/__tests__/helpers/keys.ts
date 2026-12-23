import Crypto, { type KeyObject } from 'node:crypto'
import { base64url } from '@owf/identity-common'
import type { Jwk, JwsSignerJwk, SignJwsCallback, VerifyJwsCallback } from '@owf/jose'

/**
 * An Ed25519 key with `@owf/jose` sign and verify callbacks, for tests.
 *
 * `verifyJws` verifies with this key regardless of the signer it is given, and reports this key, so a
 * test can show that the library checks the reported key rather than trusting the callback.
 */
export function createTestKey(
  keyPair: { privateKey: KeyObject; publicKey: KeyObject } = Crypto.generateKeyPairSync('ed25519')
) {
  const publicJwk = keyPair.publicKey.export({ format: 'jwk' }) as Jwk

  const signJws: SignJwsCallback = (_signer, { signingInputBytes }) => ({
    signature: base64url.encode(Crypto.sign(null, signingInputBytes, keyPair.privateKey)),
    signerJwk: publicJwk,
  })

  const verifyJws: VerifyJwsCallback = (_signer, { signingInputBytes, signature }) =>
    Crypto.verify(null, signingInputBytes, keyPair.publicKey, base64url.decode(signature))
      ? { verified: true, signerJwk: publicJwk }
      : { verified: false }

  const signer: JwsSignerJwk = { method: 'jwk', alg: 'EdDSA', publicJwk }

  return { ...keyPair, publicJwk, signJws, verifyJws, signer }
}
