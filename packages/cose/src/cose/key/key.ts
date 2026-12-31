import {
  addValidationIssue,
  bytesToString,
  concatBytes,
  ecCoordinateLengths,
  errorMessageValue,
  mlDsaPublicKeyLengths,
  mlDsaSeedLength,
  okpKeyLengths,
  stringToBytes,
} from '@owf/identity-common'
import { z } from 'zod'
import { CborStructure } from '../../cbor'
import { toLoggable } from '../../utils/loggable'
import { type AnyTypedMap, extendTypedMapEntries, keyLabel, TypedMap, typedMap } from '../../utils/typed-map'
import { zUint8Array } from '../../utils/zod'
import { CoseError } from '../error'
import { type MacAlgorithm, SignatureAlgorithm } from '../headers/defaults'
import { Curve } from './curve'
import { coseKeyToJwkClaim, coseOptionsJwkMap, jwkCoseOptionsMap, jwkToCoseKey } from './jwk'
import { KeyOps } from './key-operation'
import { KeyType } from './key-type'

/** RFC 9052 § 7.1: the parameters of every key type. */
export enum CoseKeyParameter {
  KeyType = 1,
  KeyId = 2,
  Algorithm = 3,
  KeyOps = 4,
  BaseIv = 5,
}

/** RFC 9053 § 7.1.1: the parameters of an EC2 key. */
export enum EcKeyParameter {
  Curve = -1,
  X = -2,
  Y = -3,
  D = -4,
}

/** RFC 9053 § 7.2: the parameters of an OKP key. */
export enum OkpKeyParameter {
  Curve = -1,
  X = -2,
  D = -4,
}

/** RFC 9053 § 7.3: the parameter of a symmetric key. */
export enum OctKeyParameter {
  K = -1,
}

/** RFC 9964 § 8.1.3: the parameters of an AKP key. */
export enum AkpKeyParameter {
  Pub = -1,
  Priv = -2,
}

const zCoseKeyAlgorithm = z.union([
  z.string({ error: 'Cose algorithm must be a string' }),
  z.number({ error: 'Cose algorithm must be a number' }),
])

const coseKeyEntries = [
  [CoseKeyParameter.KeyType, z.union([z.enum(KeyType), z.string()])],
  [
    CoseKeyParameter.KeyId,
    // NOTE: string is NOT allowed, but seems mDocs issued with v0.5 of this library
    // do include string keyIds. We need to ensure we don't break interop. For newly
    // created keys we ensure correct encoding.
    zUint8Array.or(z.string()).exactOptional(),
  ],
  [CoseKeyParameter.Algorithm, zCoseKeyAlgorithm.exactOptional()],
  [CoseKeyParameter.KeyOps, z.array(z.union([z.enum(KeyOps), z.string()])).exactOptional()],
  [CoseKeyParameter.BaseIv, zUint8Array.exactOptional()],
] as const

// For a key type without its own schema, as the meaning of its other labels is not known
const zCoseKeyCommon = typedMap(coseKeyEntries, { keyLabels: CoseKeyParameter })

// RFC 9053 § 7.1: the curve must be one of the key type
const zEcCurve = z.literal([
  Curve['P-256'],
  Curve['P-384'],
  Curve['P-521'],
  Curve.BrainpoolP256r1,
  Curve.BrainpoolP320r1,
  Curve.BrainpoolP384r1,
  Curve.BrainpoolP512r1,
])
const zOkpCurve = z.literal([Curve.X25519, Curve.X448, Curve.Ed25519, Curve.Ed448])

/**
 * RFC 9053 § 7.1.1: `x` and `y` keep their leading zeros, so they are as long as the field of the
 * curve. `d` is only "the private key", so its length is not checked.
 */
const ecCurveCoordinateLengths: Record<z.output<typeof zEcCurve>, number> = {
  [Curve['P-256']]: ecCoordinateLengths['P-256'],
  [Curve['P-384']]: ecCoordinateLengths['P-384'],
  [Curve['P-521']]: ecCoordinateLengths['P-521'],
  [Curve.BrainpoolP256r1]: 32,
  [Curve.BrainpoolP320r1]: 40,
  [Curve.BrainpoolP384r1]: 48,
  [Curve.BrainpoolP512r1]: 64,
}

/** RFC 8032 § 5.1.5 and § 5.2.5, RFC 7748 § 6: the size of the public and the private key. */
const okpCurveKeyLengths: Record<z.output<typeof zOkpCurve>, number> = {
  [Curve.X25519]: okpKeyLengths.X25519,
  [Curve.X448]: okpKeyLengths.X448,
  [Curve.Ed25519]: okpKeyLengths.Ed25519,
  [Curve.Ed448]: okpKeyLengths.Ed448,
}

/** Adds an issue when the byte string at `label` is not the `length` that `subject` requires. */
const validateLength = (
  ctx: z.RefinementCtx,
  {
    key,
    label,
    keyLabels,
    length,
    subject,
  }: { key: AnyTypedMap; label: number; keyLabels: Record<string | number, unknown>; length: number; subject: string }
) => {
  const value: Uint8Array | undefined = key.get(label)
  if (value === undefined || value.length === length) return

  addValidationIssue(ctx, {
    code: 'invalid_value',
    message: `Expected ${length} bytes for ${subject}`,
    path: [label],
    pathLabels: [keyLabel(label, keyLabels)],
  })
}

/** A parameter the key needs for what it is used for, but does not have */
const missingParameter = (parameter: number, keyLabels: Record<string | number, unknown>, usage: string) =>
  new CoseError(`The key has no ${keyLabel(parameter, keyLabels)} parameter, which ${usage} requires`, {
    code: 'missing_value',
    path: [parameter],
    pathLabels: [keyLabel(parameter, keyLabels)],
    context: { expected: 'Uint8Array' },
  })

/** The key type does not support what the key is used for */
const keyTypeNotSupported = (keyType: unknown, usage: string) =>
  new CoseError(`Key type ${errorMessageValue(String(keyType))} is not supported for ${usage}`, {
    code: 'unsupported',
    path: [CoseKeyParameter.KeyType],
    pathLabels: [keyLabel(CoseKeyParameter.KeyType, CoseKeyParameter)],
  })

// Only for a key the schema accepted, so that its parameters have their types
const whenValid = { when: (payload: z.core.ParsePayload) => payload.issues.length === 0 }

const ecKeyLabels = { ...CoseKeyParameter, ...EcKeyParameter }

const zEcKey = typedMap(
  extendTypedMapEntries(coseKeyEntries, [
    [EcKeyParameter.Curve, zEcCurve.exactOptional()],
    [EcKeyParameter.X, zUint8Array.exactOptional()],
    [EcKeyParameter.Y, zUint8Array.exactOptional()],
    [EcKeyParameter.D, zUint8Array.exactOptional()],
  ] as const),
  { keyLabels: ecKeyLabels }
).out.superRefine((key, ctx) => {
  const curve = key.get(EcKeyParameter.Curve)
  if (curve === undefined) return

  for (const label of [EcKeyParameter.X, EcKeyParameter.Y]) {
    validateLength(ctx, {
      key,
      label,
      keyLabels: ecKeyLabels,
      length: ecCurveCoordinateLengths[curve],
      subject: Curve[curve],
    })
  }
}, whenValid)

const okpKeyLabels = { ...CoseKeyParameter, ...OkpKeyParameter }

const zOkpKey = typedMap(
  extendTypedMapEntries(coseKeyEntries, [
    [OkpKeyParameter.Curve, zOkpCurve.exactOptional()],
    [OkpKeyParameter.X, zUint8Array.exactOptional()],
    [OkpKeyParameter.D, zUint8Array.exactOptional()],
  ] as const),
  { keyLabels: okpKeyLabels }
).out.superRefine((key, ctx) => {
  const curve = key.get(OkpKeyParameter.Curve)
  if (curve === undefined) return

  for (const label of [OkpKeyParameter.X, OkpKeyParameter.D]) {
    validateLength(ctx, {
      key,
      label,
      keyLabels: okpKeyLabels,
      length: okpCurveKeyLengths[curve],
      subject: Curve[curve],
    })
  }
}, whenValid)

const zOctKey = typedMap(
  extendTypedMapEntries(coseKeyEntries, [[OctKeyParameter.K, zUint8Array.exactOptional()]] as const),
  {
    keyLabels: { ...CoseKeyParameter, ...OctKeyParameter },
  }
).out

/** RFC 9964 § 5: the size in bytes of `pub` for each ML-DSA algorithm. */
const mlDsaAlgorithmKeyLengths = new Map<unknown, number>([
  [SignatureAlgorithm['ML-DSA-44'], mlDsaPublicKeyLengths['ML-DSA-44']],
  [SignatureAlgorithm['ML-DSA-65'], mlDsaPublicKeyLengths['ML-DSA-65']],
  [SignatureAlgorithm['ML-DSA-87'], mlDsaPublicKeyLengths['ML-DSA-87']],
])

const akpKeyLabels = { ...CoseKeyParameter, ...AkpKeyParameter }

/**
 * RFC 9964 § 3: `alg` specifies the format of `pub` and `priv`. Only the ML-DSA algorithms are
 * supported, as the parameters can't be validated for any other `alg`.
 */
const zAkpKey = typedMap(
  extendTypedMapEntries(coseKeyEntries, [
    // RFC 9964 § 3: `alg` and `pub` are required for an AKP key
    [CoseKeyParameter.Algorithm, zCoseKeyAlgorithm],
    [AkpKeyParameter.Pub, zUint8Array],
    [AkpKeyParameter.Priv, zUint8Array.exactOptional()],
  ] as const),
  { keyLabels: akpKeyLabels }
).out.superRefine((key, ctx) => {
  const algorithm = key.get(CoseKeyParameter.Algorithm)
  const publicKeyLength = mlDsaAlgorithmKeyLengths.get(algorithm)
  if (publicKeyLength === undefined) {
    addValidationIssue(ctx, {
      code: 'unsupported',
      message: 'An AKP key requires the alg ML-DSA-44, ML-DSA-65 or ML-DSA-87',
      path: [CoseKeyParameter.Algorithm],
      pathLabels: [keyLabel(CoseKeyParameter.Algorithm, akpKeyLabels)],
      context: { supported: [...mlDsaAlgorithmKeyLengths.keys()] },
    })
    return
  }

  const subject = SignatureAlgorithm[algorithm as SignatureAlgorithm]
  validateLength(ctx, { key, label: AkpKeyParameter.Pub, keyLabels: akpKeyLabels, length: publicKeyLength, subject })
  // RFC 9964 § 7.3: the seed length check MUST be performed
  validateLength(ctx, { key, label: AkpKeyParameter.Priv, keyLabels: akpKeyLabels, length: mlDsaSeedLength, subject })
}, whenValid)

// RFC 9052 § 7.1: `kty` identifies the set of parameters a key has
const keyTypeSchemas = new Map<unknown, z.ZodType>([
  [KeyType.Ec, zEcKey],
  [KeyType.Okp, zOkpKey],
  [KeyType.Oct, zOctKey],
  [KeyType.Akp, zAkpKey],
])

// The validation is on the output schema, as `create` validates against that one only
const zCoseKey = z.codec(
  zCoseKeyCommon.in,
  z.instanceof(TypedMap).superRefine((key, ctx) => {
    const schema = keyTypeSchemas.get(key.get(CoseKeyParameter.KeyType)) ?? zCoseKeyCommon.out
    for (const issue of schema.safeParse(key).error?.issues ?? []) {
      ctx.addIssue(issue as z.core.$ZodSuperRefineIssue)
    }
  }),
  {
    decode: (encoded) => TypedMap.fromMap(encoded),
    encode: (decoded) => decoded.toMap(),
  }
)

/** The labels -1 to -4, with the value types of every key type that uses them. */
type KeyTypeParameters = { [-1]: Curve | Uint8Array; [-2]: Uint8Array; [-3]: Uint8Array; [-4]: Uint8Array }

export type CoseKeyDecodedStructure =
  z.output<typeof zCoseKeyCommon> extends TypedMap<infer Schema, infer Optional>
    ? TypedMap<Schema & KeyTypeParameters, Optional | keyof KeyTypeParameters>
    : never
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

  // The structure as the schema of its key type validated it
  private get ecKey(): z.output<typeof zEcKey> | undefined {
    return this.keyType === KeyType.Ec ? (this.structure as AnyTypedMap) : undefined
  }

  private get okpKey(): z.output<typeof zOkpKey> | undefined {
    return this.keyType === KeyType.Okp ? (this.structure as AnyTypedMap) : undefined
  }

  private get octKey(): z.output<typeof zOctKey> | undefined {
    return this.keyType === KeyType.Oct ? (this.structure as AnyTypedMap) : undefined
  }

  private get akpKey(): z.output<typeof zAkpKey> | undefined {
    return this.keyType === KeyType.Akp ? (this.structure as AnyTypedMap) : undefined
  }

  public get curve() {
    return this.ecKey?.get(EcKeyParameter.Curve) ?? this.okpKey?.get(OkpKeyParameter.Curve)
  }

  public get x() {
    return this.ecKey?.get(EcKeyParameter.X) ?? this.okpKey?.get(OkpKeyParameter.X)
  }

  public get y() {
    return this.ecKey?.get(EcKeyParameter.Y)
  }

  public get d() {
    return this.ecKey?.get(EcKeyParameter.D) ?? this.okpKey?.get(OkpKeyParameter.D)
  }

  public get k() {
    return this.octKey?.get(OctKeyParameter.K)
  }

  /** The public key of an AKP key (RFC 9964) */
  public get pub() {
    return this.akpKey?.get(AkpKeyParameter.Pub)
  }

  /** The private key of an AKP key, which is the 32 byte seed for ML-DSA (RFC 9964) */
  public get priv() {
    return this.akpKey?.get(AkpKeyParameter.Priv)
  }

  /**
   * The parameters of the key for logging, by name. Private key material is redacted, and parameters
   * this class does not know are left out, as they may be private too.
   */
  public override toJSON(): unknown {
    const { keyType, keyId, algorithm, keyOps, baseIv, curve, x, y, pub } = this
    const [d, k, priv] = [this.d, this.k, this.priv].map((value) => (value ? '[redacted]' : undefined))
    const parameters = { keyType, keyId, algorithm, keyOps, baseIv, curve, x, y, pub, d, k, priv }

    return toLoggable(new Map(Object.entries(parameters).filter(([, value]) => value !== undefined)))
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
        map.set(AkpKeyParameter.Pub, options.pub)
      }

      if (options.priv !== undefined) {
        map.set(AkpKeyParameter.Priv, options.priv)
      }

      // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
      return this.fromDecodedStructure(map)
    }

    if (options.curve !== undefined) {
      map.set(EcKeyParameter.Curve, options.curve)
    }

    if (options.x !== undefined) {
      map.set(EcKeyParameter.X, options.x)
    }

    if (options.y !== undefined) {
      map.set(EcKeyParameter.Y, options.y)
    }

    if (options.d !== undefined) {
      map.set(EcKeyParameter.D, options.d)
    }

    if (options.k !== undefined) {
      map.set(OctKeyParameter.K, options.k)
    }

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }

  // TODO: add jwk zod schema
  public static fromJwk(jwk: Record<string, unknown>) {
    if (!('kty' in jwk)) {
      throw new CoseError('JWK does not contain required kty value', {
        code: 'missing_value',
        path: ['kty'],
        context: { expected: 'string' },
      })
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
      throw keyTypeNotSupported(this.keyType, 'a raw public key')
    }

    if (!this.x) {
      throw missingParameter(EcKeyParameter.X, ecKeyLabels, 'the public key')
    }

    if (this.keyType === KeyType.Okp) {
      return this.x
    }

    if (!this.y) {
      throw missingParameter(EcKeyParameter.Y, ecKeyLabels, 'the public key of an EC2 key')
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
