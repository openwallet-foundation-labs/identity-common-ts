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
 * object, and a byte string its length and first `prefixLength` bytes. Values with their own `toJSON`
 * are kept.
 *
 * An object is only converted the first time it is found: CBOR value sharing (tags 28 and 29) lets
 * untrusted input refer to a value from within itself.
 */
export function toLoggable(value: unknown, prefixLength = LOGGED_PREFIX_LENGTH, seen = new Set<unknown>()): unknown {
  if (typeof value === 'bigint') return `${value}n`

  if (value instanceof Uint8Array) {
    const prefix = hex.encode(value.subarray(0, prefixLength))
    return `Uint8Array(${value.length})${prefix && ` ${prefix}${value.length > prefixLength ? '…' : ''}`}`
  }

  if (typeof value !== 'object' || value === null || 'toJSON' in value) return value

  if (seen.has(value)) return '[Repeated]'
  seen.add(value)

  if (Array.isArray(value)) return value.map((item) => toLoggable(item, prefixLength, seen))

  const entries = value instanceof Map ? Array.from(value) : Object.entries(value)
  return Object.fromEntries(
    entries.map(([key, item]) => [String(toLoggable(key, prefixLength, seen)), toLoggable(item, prefixLength, seen)])
  )
}
