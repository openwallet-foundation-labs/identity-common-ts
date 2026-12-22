// DID Core Section 3.1: did = "did:" method-name ":" method-specific-id
const didPattern = /^did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$/

/**
 * Whether a value is a DID, without a path, query or fragment.
 *
 * @see https://www.w3.org/TR/did-core/#did-syntax
 */
export const isDid = (value: string | undefined): value is string => value !== undefined && didPattern.test(value)

/**
 * Whether a `kid` is a DID URL relative to the DID in `iss`: a path, query or fragment, which resolve by
 * appending them to the DID. A network-path reference (`//`) replaces the DID, so it is not one.
 *
 * @see https://www.w3.org/TR/did-core/#relative-did-urls
 */
export const isRelativeDidUrl = (kid: string | undefined): kid is string =>
  kid !== undefined && /^(\/(?!\/)|[?#])/.test(kid)
