import { addValidationIssue, zodErrorMap } from '@owf/identity-common'
import { z } from 'zod'
import type zCore from 'zod/v4/core'
import { customInspectSymbol, inspectAsJson, toLoggable } from './loggable'

/**
 * TypedMap provides compile-time type safety for Maps where each key has its own specific value type.
 * Unlike Map<K, V> which has the same value type V for all keys, TypedMap<Schema, OptionalKeys>
 * allows different value types per key (heterogeneous values).
 *
 * Example:
 *   type CoseKeySchema = {
 *     [CoseKeyParameter.KeyType]: KeyType     // number key → KeyType value
 *     [EcKeyParameter.Curve]: Curve           // number key → Curve value
 *     [EcKeyParameter.X]: Uint8Array          // number key → Uint8Array value
 *   }
 *
 *   const map = new TypedMap<CoseKeySchema>()
 *   map.get(CoseKeyParameter.KeyType)  // TypeScript knows this is KeyType!
 *   map.get(EcKeyParameter.Curve)      // TypeScript knows this is Curve!
 *   map.get(EcKeyParameter.X)          // TypeScript knows this is Uint8Array!
 *
 * @template Schema - Object type mapping keys to their value types
 * @template OptionalKeys - Union of keys that are optional (can be absent)
 */

// biome-ignore lint/suspicious/noExplicitAny: no explanation
export class TypedMap<Schema extends Record<PropertyKey, any>, OptionalKeys extends keyof Schema = never> {
  private readonly map: Map<keyof Schema, Schema[keyof Schema]>

  /**
   * Called whenever an entry is added, changed or removed. Set by a structure that caches the bytes
   * it was decoded from, so that the cache is dropped as soon as the map no longer matches them.
   *
   * NOTE: only changes made through this map are seen. Mutating a value in place —
   * `map.get(key)[0] = 1` — does not go through `set`/`delete`/`clear` and does not fire this, so a
   * structure that caches its encoded form has to be told about such a change explicitly.
   */
  public onChange?: () => void

  constructor(entries?: (readonly [keyof Schema, Schema[keyof Schema]])[] | null) {
    this.map = new Map(entries)
  }

  // biome-ignore lint/suspicious/noExplicitAny: no explanation
  public static fromMap<Schema extends Record<PropertyKey, any>, OptionalKeys extends keyof Schema = never>(
    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    map: Map<any, any>
  ) {
    return new TypedMap<Schema, OptionalKeys>(Array.from(map.entries()))
  }

  // biome-ignore lint/suspicious/noExplicitAny: no explanation
  public static fromObject<Schema extends Record<PropertyKey, any>, OptionalKeys extends keyof Schema = never>(
    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    object: Record<string | number, any>
  ) {
    return new TypedMap<Schema, OptionalKeys>(Array.from(Object.entries(object)))
  }

  /**
   * Type-safe get that returns the correct value type for each key.
   * Required keys return T, optional keys return T | undefined.
   */
  get<K extends keyof Schema>(key: K): K extends OptionalKeys ? Schema[K] | undefined : Schema[K] {
    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    return this.map.get(key) as any
  }

  /**
   * Type-safe set that ensures the value matches the key's type
   */
  set<K extends keyof Schema>(key: K, value: Schema[K]): this {
    this.map.set(key, value)
    this.onChange?.()
    return this
  }

  has(key: keyof Schema): boolean {
    return this.map.has(key)
  }

  delete(key: keyof Schema): boolean {
    const deleted = this.map.delete(key)
    if (deleted) this.onChange?.()
    return deleted
  }

  clear(): void {
    if (this.map.size === 0) return
    this.map.clear()
    this.onChange?.()
  }

  get size(): number {
    return this.map.size
  }

  keys(): IterableIterator<keyof Schema> {
    return this.map.keys()
  }

  values(): IterableIterator<Schema[keyof Schema]> {
    return this.map.values()
  }

  entries(): IterableIterator<[keyof Schema, Schema[keyof Schema]]> {
    return this.map.entries()
  }

  forEach(
    callbackfn: (value: Schema[keyof Schema], key: keyof Schema, map: Map<keyof Schema, Schema[keyof Schema]>) => void,
    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    thisArg?: any
  ): void {
    this.map.forEach(callbackfn, thisArg)
  }

  [Symbol.iterator](): IterableIterator<[keyof Schema, Schema[keyof Schema]]> {
    return this.map[Symbol.iterator]()
  }

  toMap(): Map<keyof Schema, Schema[keyof Schema]> {
    return new Map(this.map)
  }

  /**
   * The entries in a short form for logging. A byte string is only shown as its length, as the map
   * does not know which of its keys is a private key.
   */
  toJSON(): unknown {
    return toLoggable(
      new Map(
        Array.from(this.map, ([key, value]) => [
          key,
          (value as unknown) instanceof Uint8Array ? `Uint8Array(${value.length})` : value,
        ])
      )
    )
  }

  [customInspectSymbol](
    ...args: [depth: number, options: object, inspect: (value: unknown, options: object) => string]
  ): string {
    return inspectAsJson(this, ...args)
  }
}

// Helper type to build schema from entries array
// biome-ignore lint/suspicious/noExplicitAny: no explanation
type EntriesArrayToSchema<T extends ReadonlyArray<readonly [any, any]>> = {
  // biome-ignore lint/suspicious/noExplicitAny: no explanation
  [K in T[number][0]]: Extract<T[number], readonly [K, any]>[1]
}

/**
 * This checks whether the property is exact optional. exact optional means that the value cannot be undefined, but if used
 * in an object the key can be omitted. This is important for CBOR structures, as undefined will be encoded, and thus must be
 * omitted in most cases.
 *
 * Zod recommend to check for optionality by just parsing undefined.
 */
const isExactOptional = (schema: z.ZodType) =>
  !schema.safeParse(undefined).success && z.object({ test: schema }).safeParse({}).success

/**
 * Names a map key for an error message: `ExpirationTime (4)` when `keyLabels` has a name for the
 * key, and the bare label otherwise.
 *
 * `RegisteredCwtClaimKey[4]` is `'ExpirationTime'` for a numeric enum, so a reverse-mapped string
 * is a name. A numeric value is the enum's forward mapping and not a name.
 *
 * @see the `keyLabels` option of {@link typedMap}
 */
export function keyLabel(key: string | number, keyLabels?: Record<string | number, unknown>): string {
  const label = keyLabels?.[key]
  return typeof label === 'string' ? `${label} (${key})` : `${key}`
}

export type EntriesBase = ReadonlyArray<
  readonly [
    string | number, // for now we only allow string or number keys
    // biome-ignore lint/suspicious/noExplicitAny: no explanation
    z.ZodType<any>,
  ]
>

/**
 * A `TypedMap` with any schema. Useful as a generic constraint for structures that are generic over
 * the shape of their map, where the concrete schema is supplied by a subclass.
 */
// biome-ignore lint/suspicious/noExplicitAny: intentionally unconstrained, used as a generic bound
export type AnyTypedMap = TypedMap<any, any>

type EntryKey<Entry> = Entry extends readonly [infer Key, z.ZodType] ? Key : never

/**
 * Drops every entry from `Entries` whose key is present in `Keys`, preserving tuple order.
 */
type WithoutEntryKeys<Entries extends EntriesBase, Keys> = Entries extends readonly [
  infer Head,
  ...infer Rest extends EntriesBase,
]
  ? EntryKey<Head> extends Keys
    ? WithoutEntryKeys<Rest, Keys>
    : readonly [Head, ...WithoutEntryKeys<Rest, Keys>]
  : readonly []

export type ExtendedEntries<Base extends EntriesBase, Extra extends EntriesBase> = readonly [
  ...WithoutEntryKeys<Base, Extra[number][0]>,
  ...Extra,
]

/**
 * Merges a base set of `typedMap` entries with additional ones, so a structure can be extended for a
 * specific profile (e.g. a status list CWT payload extending the registered CWT claims).
 *
 * An entry in `extra` that reuses a key from `base` replaces it, both in the resulting type and at
 * runtime. That is what makes it possible to narrow an inherited claim, e.g. turning the optional
 * registered `sub` claim into a required one. Without the replacement the two schemas for the same
 * key would collapse into a union and the key would stay optional.
 */
export function extendTypedMapEntries<const Base extends EntriesBase, const Extra extends EntriesBase>(
  base: Base,
  extra: Extra
): ExtendedEntries<Base, Extra> {
  const overriddenKeys = new Set<string | number>(extra.map(([key]) => key))

  return [...base.filter(([key]) => !overriddenKeys.has(key)), ...extra] as unknown as ExtendedEntries<Base, Extra>
}

type InferredEntries<Entries extends EntriesBase> = {
  [K in keyof Entries]: readonly [Entries[K][0], z.infer<Entries[K][1]>]
}
type InferredSchema<Entries extends EntriesBase> = EntriesArrayToSchema<InferredEntries<Entries>>

type OptionalKeys<Entries extends EntriesBase> = Entries[number] extends infer E
  ? E extends readonly [infer K, infer V]
    ? // biome-ignore lint/suspicious/noExplicitAny: no explanation
      V extends z.ZodExactOptional<any>
      ? K
      : never
    : never
  : never

/**
 * Utility function to create a typed map codec.
 * Takes an array of [key, valueSchema] entries to support any key type (including non-string keys for CBOR).
 *
 * Example:
 *   const coseKeyMap = typedMap([
 *     [CoseKeyParameter.KeyType, z.number()],
 *     [EcKeyParameter.Curve, z.number()],
 *     [EcKeyParameter.X, z.instanceof(Uint8Array)]
 *   ] as const)
 *
 * The resulting schema validates a Map and transforms it to TypedMap<Schema, never>.
 */
export function typedMap<const Entries extends EntriesBase>(
  entries: Entries,
  {
    allowAdditionalKeys = true,
    keyLabels,
    encode,
    decode,
  }: {
    /**
     * Whether to allow additional keys in the typed map
     *
     * @default true
     */
    allowAdditionalKeys?: boolean

    /**
     * Human-readable names for the map's keys, used in validation errors so that a bare CBOR
     * label (`Expected key '4' to be defined.`) is not all a reader gets.
     *
     * A numeric TypeScript enum can be passed straight in — its reverse mapping supplies the
     * names — and several can be merged with a spread:
     *
     *   typedMap(entries, { keyLabels: { ...RegisteredCwtClaimKey, ...StatusListCwtClaimKey } })
     *
     * An explicit record (`{ 4: 'exp' }`) works too. Keys with no name keep their raw label.
     */
    keyLabels?: Record<string | number, unknown>

    /**
     * Allows overriding the encode function. The original encode method is passed as second
     * argument, so you can use this method to pre/post process
     */
    encode?: (
      decoded: TypedMap<InferredSchema<Entries>, OptionalKeys<Entries>>,
      originalEncode: (decoded: TypedMap<InferredSchema<Entries>, OptionalKeys<Entries>>) => Map<unknown, unknown>
    ) => Map<unknown, unknown>

    /**
     * Allows overriding the decode function. The original decode method is passed as second
     * argument, so you can use this method to pre/post process
     */
    decode?: (
      encoded: Map<unknown, unknown>,
      originalDecode: (decoded: Map<unknown, unknown>) => TypedMap<InferredSchema<Entries>, OptionalKeys<Entries>>
    ) => TypedMap<InferredSchema<Entries>, OptionalKeys<Entries>>
  } = {}
) {
  // Create a set of required keys (non-optional) for validation
  const requiredKeys = entries.filter(([, valueSchema]) => !isExactOptional(valueSchema)).map(([key]) => key)

  const schemaMap = new Map(entries)

  const labelFor = (key: string | number) => keyLabel(key, keyLabels)

  const originalEncode = (decoded: TypedMap<InferredSchema<Entries>, OptionalKeys<Entries>>) => decoded.toMap()
  const originalDecode = (encoded: Map<unknown, unknown>) =>
    TypedMap.fromMap<InferredSchema<Entries>, OptionalKeys<Entries>>(encoded)

  return z.codec(
    // Input is untyped map
    z.map(z.unknown(), z.unknown()),
    // Output is typed map
    z.instanceof<typeof TypedMap<InferredSchema<Entries>, OptionalKeys<Entries>>>(TypedMap).superRefine((map, ctx) => {
      // Check there's no additional keys in the map if not allowed
      const additionalKeys = Array.from(map.keys()).filter((key) => !schemaMap.has(key as string | number))
      if (additionalKeys.length > 0 && !allowAdditionalKeys) {
        if (additionalKeys.some((key) => typeof key !== 'string' && typeof key !== 'number')) {
          ctx.addIssue({
            code: 'invalid_key',
            origin: 'map',
            continue: true,
            path: [],
            input: map,
            issues: [],
            message: 'Key found in map that is not a string or number',
          })
        }
        // One issue for all of them, at the map, as zod reports the unrecognized keys of an object
        const keys = additionalKeys.filter((key) => typeof key === 'string' || typeof key === 'number')
        if (keys.length > 0) {
          ctx.addIssue({
            code: 'unrecognized_keys',
            continue: true,
            path: [],
            input: map,
            keys,
            message: `Unexpected ${keys.length === 1 ? 'key' : 'keys'} ${keys.map((key) => `'${labelFor(key)}'`).join(', ')} found in map, additional keys are not allowed.`,
          } as unknown as zCore.$ZodSuperRefineIssue)
        }
      }

      for (const [key, valueSchema] of schemaMap.entries()) {
        const hasKey = map.has(key)
        const value = map.get(key)

        if (!hasKey && requiredKeys.includes(key)) {
          // What the value schema expects, as zod reports it for an absent value
          const absent = valueSchema.safeParse(undefined).error?.issues[0]
          addValidationIssue(ctx, {
            code: 'missing_value',
            message: `Expected key '${labelFor(key)}' to be defined.`,
            path: [key],
            pathLabels: [labelFor(key)],
            context: { expected: absent?.code === 'invalid_type' ? absent.expected : 'value' },
          })
          continue
        }

        // If key is not in the map, and also not required, skip validation
        if (!hasKey && !requiredKeys.includes(key)) {
          continue
        }

        // The options of the parse of the map itself, which a nested parse does not get
        const parseResult = valueSchema.safeParse(value, { reportInput: true, error: zodErrorMap })
        if (!parseResult.success) {
          for (const issue of parseResult.error.issues) {
            // The labels of a nested typed map cover the end of its path, see `pathLabels`
            const labels = (issue as { pathLabels?: PropertyKey[] }).pathLabels ?? []
            ctx.addIssue({
              ...issue,
              path: [key, ...issue.path],
              pathLabels: [labelFor(key), ...issue.path.slice(0, issue.path.length - labels.length), ...labels],
            } as zCore.$ZodSuperRefineIssue)
          }
        }
      }
    }),
    {
      decode: (input) => (decode ? decode(input, originalDecode) : originalDecode(input)),
      encode: (output) => (encode ? encode(output, originalEncode) : originalEncode(output)),
    }
  )
}
