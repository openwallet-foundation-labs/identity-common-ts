import { type OrPromise, zBase64Url, zNonEmptyString } from '@owf/identity-common'
import z from 'zod'
import { zJweAlg, zJweEnc } from '../jwa/z-alg'
import type { Jwk } from '../jwk/z-jwk'
import { zPublicJwk } from '../jwk/z-jwk'
import type { JwsSignerJwk } from '../jws/signer'
import { zJwsProtectedHeader } from '../jws/z-jws'
import { NO_EMPTY_PARTS, zCompactSerialization } from '../utils/z-common'

// The encrypted key, for direct key agreement and direct encryption
const EMPTY_PARTS_DIRECT = [1]
// The initialization vector and the authentication tag, for integrated encryption
const EMPTY_PARTS_HPKE = [2, 4]

/**
 * A JWE in compact serialization.
 *
 * The encrypted key part may be empty, as it is for direct key agreement (`ECDH-ES`) and direct
 * encryption (`dir`). The initialization vector and authentication tag are both empty for integrated
 * encryption (`HPKE-0`), and otherwise not: RFC 7516 allows an empty tag for an algorithm without
 * one, but every registered `enc` has one. `decodeJwtHeader` checks that they fit the `alg`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7516#section-7.1
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-jose-hpke-encrypt-22#section-5
 */
export const zCompactJwe = zCompactSerialization('jwe', {
  partCount: 5,
  allowedEmptyParts: [NO_EMPTY_PARTS, EMPTY_PARTS_DIRECT, EMPTY_PARTS_HPKE],
})

/**
 * The header parameters registered for a JWE. The ones a JWE shares with a JWS are validated as in
 * `zJwsProtectedHeader`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc7516#section-4.1
 */
export const zJweHeader = z
  .object({
    ...zJwsProtectedHeader.omit({ alg: true, b64: true, trust_chain: true }).shape,

    alg: zJweAlg,
    enc: zJweEnc,
    zip: zNonEmptyString.optional(),

    /** The ephemeral public key of the originator, for the key agreement algorithms. */
    epk: zPublicJwk.optional(),

    /** Agreement PartyUInfo, base64url encoded. */
    apu: zBase64Url.optional(),

    /** Agreement PartyVInfo, base64url encoded. */
    apv: zBase64Url.optional(),
  })
  .loose()

export type JweHeader = z.infer<typeof zJweHeader>

/**
 * The recipient a JWE is encrypted for, and how: with either an `enc`, or with an `info` for integrated
 * encryption, such as `HPKE-0`, where `alg` also encrypts the content.
 *
 * Encryption and decryption themselves are performed by callbacks: this package models the
 * structures and leaves the cryptography to the caller.
 */
export type JweEncryptor = JwsSignerJwk &
  (
    | {
        /** The content encryption algorithm. */
        enc: string

        /** Agreement PartyUInfo, base64url encoded. */
        apu?: string

        /** Agreement PartyVInfo, base64url encoded. */
        apv?: string

        info?: undefined
      }
    | {
        /** The HPKE `info` to encrypt with. */
        info: Uint8Array

        enc?: undefined
        apu?: undefined
        apv?: undefined
      }
  )

/**
 * Encrypts `data` for `encryptor`, returning the JWE in compact serialization.
 *
 * The protected header must have the `alg` of the encryptor, and the `kid` of its `publicJwk` when that has one.
 */
export type EncryptJweCallback = (
  encryptor: JweEncryptor,
  data: string
) => OrPromise<{
  encryptionJwk: Jwk
  jwe: string
}>

export interface DecryptJweCallbackOptions {
  /** The key to decrypt with, when the caller knows which one applies. */
  jwk?: Jwk

  /**
   * The HPKE `info` to decrypt with. It's always given when integrated encryption, such as `HPKE-0`, is allowed: without
   * it, such a JWE must not be decrypted.
   */
  info?: Uint8Array
}

/**
 * Decrypts a compact JWE, returning the plaintext and the JWK of the key it was decrypted with.
 *
 * Return `{ decrypted: false }` for expected failures, such as an invalid ciphertext or
 * authentication tag or a key mismatch. Throw only for unexpected failures, such as an unavailable
 * key store.
 */
export type DecryptJweCallback = (
  jwe: string,
  options?: DecryptJweCallbackOptions
) => OrPromise<
  | {
      decrypted: true
      decryptionJwk: Jwk
      payload: string
    }
  | {
      decrypted: false
      decryptionJwk?: Jwk
      payload?: string
    }
>
