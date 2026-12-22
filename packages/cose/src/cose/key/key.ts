import { addValidationIssue, bytesToString, concatBytes, stringToBytes } from '@owf/identity-common'
import { z } from 'zod'
import { CborStructure } from '../../cbor'
import { TypedMap, typedMap } from '../../utils/typed-map'
import { zUint8Array } from '../../utils/zod'
import {
  CoseInvalidKtyForRawError,
  CoseInvalidValueForKtyError,
  CoseXNotDefinedError,
  CoseYNotDefinedError,
} from '../error'
import { type MacAlgorithm, SignatureAlgorithm } from '../headers/defaults'
import { Curve } from './curve'
import { coseKeyToJwkClaim, coseOptionsJwkMap, jwkCoseOptionsMap, jwkToCoseKey } from './jwk'
import { KeyOps } from './key-operation'
import { KeyType } from './key-type'

export enum CoseKeyParameter {
  KeyType = 1,
  KeyId = 2,
  Algorithm = 3,
  KeyOps = 4,
  BaseIv = 5,

  // EC Key or Oct with K. An AKP key has its `pub` at -1 and its `priv` at -2 (RFC 9964 § 8.1.3)
  CurveOrK = -1,
  X = -2,
  Y = -3,
  D = -4,
}

// Zod schema for the parameters of a CoseKey
const zCoseKeyParameters = typedMap(
  [
    [CoseKeyParameter.KeyType, z.union([z.enum(KeyType), z.string()])],
    [
      CoseKeyParameter.KeyId,
      // NOTE: string is NOT allowed, but seems mDocs issued with v0.5 of this library
      // do include string keyIds. We need to ensure we don't break interop. For newly
      // created keys we ensure correct encoding.
      zUint8Array.or(z.string()).exactOptional(),
    ],
    [
      CoseKeyParameter.Algorithm,
      z
        .union([
          z.string({ error: 'Cose algorithm must be a string' }),
          z.number({ error: 'Cose algorithm must be a number' }),
        ])
        .exactOptional(),
    ],
    [CoseKeyParameter.KeyOps, z.array(z.union([z.enum(KeyOps), z.string()])).exactOptional()],
    [CoseKeyParameter.BaseIv, zUint8Array.exactOptional()],
    [CoseKeyParameter.CurveOrK, z.union([z.enum(Curve), zUint8Array]).exactOptional()],
    [CoseKeyParameter.X, zUint8Array.exactOptional()],
    [CoseKeyParameter.Y, zUint8Array.exactOptional()],
    [CoseKeyParameter.D, zUint8Array.exactOptional()],
  ] as const,
  { keyLabels: CoseKeyParameter }
)

/** RFC 9964 § 5: the size in bytes of `pub` for each ML-DSA algorithm. */
const mlDsaPublicKeyLengths = new Map<unknown, number>([
  [SignatureAlgorithm['ML-DSA-44'], 1312],
  [SignatureAlgorithm['ML-DSA-65'], 1952],
  [SignatureAlgorithm['ML-DSA-87'], 2592],
])

/** RFC 9964 § 4: `priv` is the seed, for every ML-DSA algorithm. */
const mlDsaSeedLength = 32

/**
 * RFC 9964 § 3: `alg` and `pub` are required for an AKP key, and `alg` specifies their format. Only
 * the ML-DSA algorithms are supported, as the parameters can't be validated for any other `alg`.
 */
const validateAkpKey = (key: z.output<typeof zCoseKeyParameters>, ctx: z.RefinementCtx) => {
  if (key.get(CoseKeyParameter.KeyType) !== KeyType.Akp) return

  const publicKeyLength = mlDsaPublicKeyLengths.get(key.get(CoseKeyParameter.Algorithm))
  if (publicKeyLength === undefined) {
    addValidationIssue(ctx, {
      code: 'unsupported',
      message: 'An AKP key requires the alg ML-DSA-44, ML-DSA-65 or ML-DSA-87',
      path: [CoseKeyParameter.Algorithm],
      pathLabels: ['Algorithm (3)'],
      context: { supported: [...mlDsaPublicKeyLengths.keys()] },
    })
    return
  }

  const pub = key.get(CoseKeyParameter.CurveOrK)
  if (!(pub instanceof Uint8Array) || pub.length !== publicKeyLength) {
    addValidationIssue(ctx, {
      code: 'invalid_value',
      message: `The pub of an ${SignatureAlgorithm[key.get(CoseKeyParameter.Algorithm) as SignatureAlgorithm]} key must be ${publicKeyLength} bytes`,
      path: [CoseKeyParameter.CurveOrK],
      pathLabels: ['Pub (-1)'],
    })
  }

  if (key.has(CoseKeyParameter.X) && key.get(CoseKeyParameter.X)?.length !== mlDsaSeedLength) {
    addValidationIssue(ctx, {
      code: 'invalid_value',
      message: `The priv of an ML-DSA key must be the seed of ${mlDsaSeedLength} bytes`,
      path: [CoseKeyParameter.X],
      pathLabels: ['Priv (-2)'],
    })
  }
}

// The refinement is on the output schema, as `create` validates against that one only
const zCoseKey = z.codec(zCoseKeyParameters.in, zCoseKeyParameters.out.superRefine(validateAkpKey), {
  decode: (encoded) => TypedMap.fromMap(encoded) as z.output<typeof zCoseKeyParameters>,
  encode: (decoded) => decoded.toMap(),
})

// Infer structure type from Zod schema
export type CoseKeyDecodedStructure = z.output<typeof zCoseKey>
export type CoseKeyEncodedStructure = z.input<typeof zCoseKey>

// Manual options type (user-facing API)
export type CoseKeyOptions = {
  keyType: KeyType | string
  keyId?: string
  algorithm?: string | number
  keyOps?: Array<KeyOps | string>
  baseIv?: Uint8Array

  curve?: Curve
  x?: Uint8Array
  y?: Uint8Array

  d?: Uint8Array

  k?: Uint8Array

  /** The public key of an AKP key (RFC 9964) */
  pub?: Uint8Array
  /** The private key of an AKP key, which is the 32 byte seed for ML-DSA (RFC 9964) */
  priv?: Uint8Array
}

export class CoseKey extends CborStructure<CoseKeyEncodedStructure, CoseKeyDecodedStructure> {
  public static override get encodingSchema() {
    return zCoseKey
  }

  public get keyType() {
    return this.structure.get(CoseKeyParameter.KeyType)
  }

  public get keyId() {
    const keyId = this.structure.get(CoseKeyParameter.KeyId)
    return keyId instanceof Uint8Array ? bytesToString(keyId) : keyId
  }

  public get algorithm() {
    return this.structure.get(CoseKeyParameter.Algorithm) as SignatureAlgorithm | MacAlgorithm | undefined
  }

  public get keyOps() {
    return this.structure.get(CoseKeyParameter.KeyOps)
  }

  public get baseIv() {
    return this.structure.get(CoseKeyParameter.BaseIv)
  }

  public get curve() {
    if (this.keyType === KeyType.Ec || this.keyType === KeyType.Okp) {
      // Casting is needed, as it can be both Curve or K
      return this.structure.get(CoseKeyParameter.CurveOrK) as Curve | undefined
    }

    return undefined
  }

  public get x() {
    // The label of `x` is the one of the private key for an AKP key
    if (this.keyType === KeyType.Akp) return undefined
    return this.structure.get(CoseKeyParameter.X)
  }

  public get y() {
    return this.structure.get(CoseKeyParameter.Y)
  }

  public get d() {
    return this.structure.get(CoseKeyParameter.D)
  }

  public get k() {
    if (this.keyType === KeyType.Oct) {
      return this.structure.get(CoseKeyParameter.CurveOrK) as Uint8Array | undefined
    }
    return undefined
  }

  /** The public key of an AKP key (RFC 9964) */
  public get pub() {
    if (this.keyType !== KeyType.Akp) return undefined
    return this.structure.get(CoseKeyParameter.CurveOrK) as Uint8Array | undefined
  }

  /** The private key of an AKP key, which is the 32 byte seed for ML-DSA (RFC 9964) */
  public get priv() {
    if (this.keyType !== KeyType.Akp) return undefined
    return this.structure.get(CoseKeyParameter.X)
  }

  public static create(options: CoseKeyOptions) {
    const map: CoseKeyDecodedStructure = new TypedMap([[CoseKeyParameter.KeyType, options.keyType]])

    if (options.keyId !== undefined) {
      map.set(CoseKeyParameter.KeyId, stringToBytes(options.keyId))
    }

    if (options.algorithm !== undefined) {
      map.set(CoseKeyParameter.Algorithm, options.algorithm)
    }

    if (options.keyOps !== undefined) {
      map.set(CoseKeyParameter.KeyOps, options.keyOps)
    }

    if (options.baseIv !== undefined) {
      map.set(CoseKeyParameter.BaseIv, options.baseIv)
    }

    // The labels of `pub` and `priv` are the ones of `curve` and `x` for the other key types
    if (options.keyType === KeyType.Akp) {
      if (options.pub !== undefined) {
        map.set(CoseKeyParameter.CurveOrK, options.pub)
      }

      if (options.priv !== undefined) {
        map.set(CoseKeyParameter.X, options.priv)
      }

      // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
      return this.fromDecodedStructure(map)
    }

    if (options.curve !== undefined) {
      map.set(CoseKeyParameter.CurveOrK, options.curve)
    }

    if (options.x !== undefined) {
      map.set(CoseKeyParameter.X, options.x)
    }

    if (options.y !== undefined) {
      map.set(CoseKeyParameter.Y, options.y)
    }

    if (options.d !== undefined) {
      map.set(CoseKeyParameter.D, options.d)
    }

    if (options.k !== undefined) {
      map.set(CoseKeyParameter.CurveOrK, options.k)
    }

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }

  // TODO: add jwk zod schema
  public static fromJwk(jwk: Record<string, unknown>) {
    if (!('kty' in jwk)) {
      throw new CoseInvalidValueForKtyError('JWK does not contain required kty value')
    }

    const options = Object.entries(jwk).reduce((prev, [key, value]) => {
      const mappedKey = jwkCoseOptionsMap[key] ?? key

      const mapFunction = jwkToCoseKey[key as keyof typeof jwkToCoseKey]
      const convertedValue = mapFunction ? mapFunction(value, jwk) : value

      // Only include if value is not undefined
      if (convertedValue !== undefined) {
        // biome-ignore lint/performance/noAccumulatingSpread: time-complexity is not relevant here
        return { ...prev, [mappedKey]: convertedValue }
      }

      return prev
    }, {} as CoseKeyOptions)

    // biome-ignore lint/complexity/noThisInStatic: this.create is intentional for subclass support
    return this.create(options)
  }

  public get publicKey() {
    // Always set, as the schema requires it for an AKP key
    if (this.pub) return this.pub

    if (this.keyType !== KeyType.Ec && this.keyType !== KeyType.Okp) {
      throw new CoseInvalidKtyForRawError()
    }

    if (!this.x) {
      throw new CoseXNotDefinedError()
    }

    if (this.keyType === KeyType.Okp) {
      return this.x
    }

    if (!this.y) {
      throw new CoseYNotDefinedError()
    }

    return concatBytes(Uint8Array.from([0x04]), this.x, this.y)
  }

  public get jwk(): Record<string, unknown> {
    // Convert CoseKey properties to JWK format
    const options: CoseKeyOptions = {
      keyType: this.keyType,
      keyId: this.keyId,
      algorithm: this.algorithm,
      keyOps: this.keyOps,
      baseIv: this.baseIv,
      curve: this.curve,
      x: this.x,
      y: this.y,
      d: this.d,
      k: this.k,
      pub: this.pub,
      priv: this.priv,
    }

    return Object.entries(options).reduce(
      (prev, [key, value]) => ({
        // biome-ignore lint/performance/noAccumulatingSpread: time-complexity is not relevant here
        ...prev,
        [coseOptionsJwkMap[key] ?? key]:
          typeof coseKeyToJwkClaim[key as keyof typeof coseKeyToJwkClaim] === 'function'
            ? // @ts-ignore
              coseKeyToJwkClaim[key as keyof typeof coseKeyToJwkClaim](value)
            : undefined,
      }),
      {}
    )
  }
}
