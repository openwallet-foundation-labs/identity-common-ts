import { digest, ES256, generateSalt } from '@owf/crypto'
import type { Jwk, SignJwsCallback, VerifyJwsCallback } from '@owf/jose'

export { digest, ES256, generateSalt }

/**
 * Creates an ES256 key pair, with the `@owf/jose` callbacks that sign and verify with it.
 *
 * The callbacks report the public key they used, which the library checks — for a key binding JWT,
 * against the `cnf` claim of the SD-JWT.
 */
export const createSignerVerifier = async () => {
  const { privateKey, publicKey } = await ES256.generateKeyPair()
  // WebCrypto adds `key_ops` and `ext` to an exported key, which are not needed in e.g. a `cnf` claim
  const { key_ops: _keyOps, ext: _ext, ...publicJwk } = publicKey as Jwk
  const sign = await ES256.getSigner(privateKey)
  const verify = await ES256.getVerifier(publicKey)

  const signJws: SignJwsCallback = async (_signer, { signingInput }) => ({
    signature: await sign(signingInput),
    signerJwk: publicJwk,
  })

  const verifyJws: VerifyJwsCallback = async (_signer, { signingInput, signature }) =>
    (await verify(signingInput, signature)) ? { verified: true, signerJwk: publicJwk } : { verified: false }

  return { signJws, verifyJws, publicJwk }
}
