import type { JwsSigner, SignJwsCallback, VerifyJwsCallback } from '@owf/jose'
import type z from 'zod'
import type { zKbJwtPayload } from '../z-kb-jwt'

export const SD_SEPARATOR = '~'
export const SD_LIST_KEY = '...'
export const SD_DIGEST = '_sd'
export const SD_DECOY = '_sd_decoy'
export const KB_JWT_TYP = 'kb+jwt'

export type SdJwtCompact = string
export type Base64urlString = string

export type DisclosureData<T> = [string, string, T] | [string, T]

export const encodePathSegment = (segment: string) => segment.replace(/~/g, '~0').replace(/\./g, '~1')

export const encodePath = (segments: string[]) => segments.map(encodePathSegment).join('.')

/** The segments of a path that `encodePath` joined */
export const decodePath = (path: string) =>
  path.split('.').map((segment) => segment.replace(/~1/g, '.').replace(/~0/g, '~'))

// based on https://www.iana.org/assignments/named-information/named-information.xhtml
export const IANA_HASH_ALGORITHMS = [
  'sha-256',
  'sha-256-128',
  'sha-256-120',
  'sha-256-96',
  'sha-256-64',
  'sha-256-32',
  'sha-384',
  'sha-512',
  'sha3-224',
  'sha3-256',
  'sha3-384',
  'sha3-512',
  'blake2s-256',
  'blake2b-256',
  'blake2b-512',
  'k12-256',
  'k12-512',
] as const

export type HashAlgorithm = (typeof IANA_HASH_ALGORITHMS)[number]

export const DEFAULT_SECURE_HASH_ALGORITHMS = [
  'sha-256',
  'sha-384',
  'sha-512',
  'sha3-256',
  'sha3-384',
  'sha3-512',
  'blake2s-256',
  'blake2b-256',
  'blake2b-512',
  'k12-256',
  'k12-512',
] as const satisfies ReadonlyArray<HashAlgorithm>

/**
 * Configuration of an SD-JWT instance.
 *
 * Signing and verification go through `@owf/jose` callbacks, which sign and verify the exact bytes the
 * library computed and report the key they used. That is what allows the key to be checked against
 * the algorithm and — for a key binding JWT — against the `cnf` claim.
 */
export type SdJwtConfig = {
  omitTyp?: boolean
  hasher?: Hasher
  hashAlg?: HashAlgorithm
  allowedDisclosureHashAlgorithms?: ReadonlyArray<HashAlgorithm>
  saltGenerator?: SaltGenerator

  /**
   * Signs the issuer-signed JWT. The signer is passed to `issue`, or is a `custom` signer with
   * `signAlg` when none is passed.
   */
  signJws?: SignJwsCallback

  /** The `alg` of the issuer-signed JWT, when no signer is passed to `issue`. */
  signAlg?: string

  /** Verifies the issuer-signed JWT, and decides whether the issuer's key is trusted. */
  verifyJws?: VerifyJwsCallback

  /** How the key binding JWT is signed and verified. */
  keyBinding?: {
    /**
     * Signs the key binding JWT, with the signer passed to `present`.
     *
     * @default signJws
     */
    signJws?: SignJwsCallback

    /** The `alg` of the key binding JWT, when no signer is passed to `present`. */
    signAlg?: string

    /**
     * Verifies the key binding JWT, against the key the `cnf` claim of the SD-JWT names by `jwk`, `jkt` or `kid`.
     *
     * @default verifyJws
     */
    verifyJws?: VerifyJwsCallback
  }
}

export type KbOptions = {
  /** The claims of the key binding JWT. `sd_hash` is computed over the presentation. */
  payload: OmitKeys<z.input<typeof zKbJwtPayload>, 'sd_hash'>

  /** The signer of the key binding JWT. Defaults to a `custom` signer with `keyBinding.signAlg`. */
  signer?: JwsSigner
}

export type OrPromise<T> = T | Promise<T>

export type Hasher = (data: string | ArrayBuffer, alg: string) => OrPromise<Uint8Array>
export type SaltGenerator = (length: number) => OrPromise<string>
export type HasherAndAlg = {
  hasher: Hasher
  alg: string
}

/** The hasher the digests of an SD-JWT are computed with, and the `_sd_alg` values that are accepted. */
export interface SdJwtHashOptions {
  hasher: Hasher

  /**
   * The `_sd_alg` values that are accepted.
   *
   * @default DEFAULT_SECURE_HASH_ALGORITHMS
   */
  allowedHashAlgorithms?: ReadonlyArray<HashAlgorithm>
}

// This functions are sync versions
export type HasherSync = (data: string, alg: string) => Uint8Array

/** {@link SdJwtHashOptions} with a synchronous hasher. */
export interface SdJwtHashSyncOptions extends Omit<SdJwtHashOptions, 'hasher'> {
  hasher: HasherSync
}
export type SaltGeneratorSync = (length: number) => string
export type HasherAndAlgSync = {
  hasher: HasherSync
  alg: string
}

/**
 * `T` without the keys in `K`.
 *
 * Written as a mapped type over `keyof T` rather than as `Omit<T, K>`, because `Omit` reduces a type
 * carrying an index signature — which every `.loose()` schema does — to that index signature alone.
 */
export type OmitKeys<T, K extends PropertyKey> = {
  [P in keyof T as P extends K ? never : P]: T[P]
}

type NonNever<T> = {
  [P in keyof T as T[P] extends never ? never : P]: T[P]
}

export type SD<Payload> = { [SD_DIGEST]?: Array<keyof Payload> }
export type DECOY = { [SD_DECOY]?: number }

/**
 * This is a disclosureFrame type that is used to represent the structure of what is being disclosed.
 * DisclosureFrame is made from the payload type.
 *
 * For example, if the payload is
 * {
 *  foo: 'bar',
 *  test: {
 *   zzz: 'yyy',
 *  }
 *  arr: ['1', '2', {a: 'b'}]
 * }
 *
 * The disclosureFrame can be subset of:
 * {
 *  _sd: ["foo", "test", "arr"],
 *  test: {
 *    _sd: ["zzz"],
 *  },
 *  arr: {
 *    _sd: ["0", "1", "2"],
 *    "2": {
 *      _sd: ["a"],
 *    }
 *  }
 * }
 *
 * The disclosureFrame can be used with decoy.
 * Decoy can be used like this:
 * {
 *  ...
 *  _sd: ...
 *  _sd_decoy: 1 // number of decoy in this layer
 * }
 *
 */
type Frame<Payload> =
  Payload extends Array<infer U>
    ? U extends object
      ? Record<number, Frame<U>> & SD<Payload> & DECOY
      : SD<Payload> & DECOY
    : Payload extends Record<string, unknown>
      ? NonNever<
          {
            [K in keyof Payload]?: NonNullable<Payload[K]> extends object ? Frame<Payload[K]> : never
          } & SD<Payload> &
            DECOY
        >
      : SD<Payload> & DECOY

/**
 * This is a disclosureFrame type that is used to represent the structure of what is being disclosed.
 */
export type Extensible = Record<string, unknown | boolean>

export type DisclosureFrame<T extends Extensible> = Frame<T>

/**
 * This is a presentationFrame type that is used to represent the structure of what is being presented.
 * PresentationFrame is made from the payload type.
 * const claims = {
      firstname: 'John',
      lastname: 'Doe',
      ssn: '123-45-6789',
      id: '1234',
      data: {
        firstname: 'John',
        lastname: 'Doe',
        ssn: '123-45-6789',
        list: [{ r: 'd' }, 'b', 'c'],
        list2: ['1', '2', '3'],
        list3: ['1', null, 2],
      },
      data2: {
        hi: 'bye',
      },
    };

  Example of a presentationFrame:
  const presentationFrame: PresentationFrame<typeof claims> = {
    firstname: true,
    lastname: true,
    ssn: true,
    id: 'true',
    data: {
      firstname: true,
      list: {
        1: true,
        0: {
          r: true,
        },
      },
      list2: {
        1: true,
      },
      list3: true,
    },
    data2: true,
  };
*/
type PFrame<Payload> =
  Payload extends Array<infer U>
    ? U extends object
      ? Record<number, PFrame<U> | boolean> | boolean
      : Record<number, boolean> | boolean
    : {
        [K in keyof Payload]?: NonNullable<Payload[K]> extends object ? PFrame<Payload[K]> | boolean : boolean
      }

export type PresentationFrame<T extends Extensible> = PFrame<T>
