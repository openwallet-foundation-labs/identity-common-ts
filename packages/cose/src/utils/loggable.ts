import { hex } from '@owf/identity-common'

const LOGGED_PREFIX_LENGTH = 8

/** Key of the method Node.js, Deno and Bun call to log an object. */
export const customInspectSymbol = Symbol.for('nodejs.util.inspect.custom')

type Inspect = (value: unknown, options: object) => string

/** Logs `value` as its class name with its `toJSON` form. */
export function inspectAsJson(value: { toJSON(): unknown }, depth: number, options: object, inspect: Inspect): string {
  return `${value.constructor.name} ${inspect(value.toJSON(), { ...options, depth })}`
}

/**
 * Converts a decoded CBOR value to a form suitable for logging and `JSON.stringify`: a map becomes an
 * object, and a byte string its length and first bytes. Values with their own `toJSON` are kept.
 *
 * An object is only converted the first time it is found: CBOR value sharing (tags 28 and 29) lets
 * untrusted input refer to a value from within itself.
 */
export function toLoggable(value: unknown, seen = new Set<unknown>()): unknown {
  if (typeof value === 'bigint') return `${value}n`

  if (value instanceof Uint8Array) {
    const prefix = hex.encode(value.subarray(0, LOGGED_PREFIX_LENGTH))
    return `Uint8Array(${value.length}) ${prefix}${value.length > LOGGED_PREFIX_LENGTH ? '…' : ''}`.trimEnd()
  }

  if (typeof value !== 'object' || value === null || 'toJSON' in value) return value

  if (seen.has(value)) return '[Repeated]'
  seen.add(value)

  if (Array.isArray(value)) return value.map((item) => toLoggable(item, seen))

  const entries = value instanceof Map ? Array.from(value) : Object.entries(value)
  return Object.fromEntries(entries.map(([key, item]) => [String(toLoggable(key, seen)), toLoggable(item, seen)]))
}
