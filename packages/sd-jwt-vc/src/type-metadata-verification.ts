import { type Disclosure, SD_DIGEST, SD_LIST_KEY } from '@sd-jwt/core'
import type { Claim, ClaimPath, TypeMetadataFormat } from './sd-jwt-vc-type-metadata-format'

export type TypeMetadataVerificationResult = {
  extraClaims: ClaimPath[]
  missingMandatoryClaims: ClaimPath[]
  undisclosedMandatoryClaims: ClaimPath[]
  invalidNonSelectivelyDisclosableClaims: ClaimPath[]
  invalidSelectivelyDisclosableClaims: ClaimPath[]
}

const REGISTERED_CLAIMS = ['iss', 'nbf', 'exp', 'iat', 'sub', 'cnf', 'vct', 'vct#integrity', 'aka_vcts', 'status']

type PresentClaim = {
  path: Array<string | number>
  isSd: boolean
  isUndisclosed?: boolean
}

export function claimPathsEqual(path1: ClaimPath, path2: ClaimPath): boolean {
  if (path1.length !== path2.length) return false
  return path1.every((seg, idx) => seg === path2[idx])
}

function segmentsMatch(claimPath: ClaimPath, presentPath: Array<string | number>, length: number): boolean {
  for (let i = 0; i < length; i++) {
    const seg = claimPath[i]
    if (seg === null ? typeof presentPath[i] !== 'number' : seg !== presentPath[i]) return false
  }
  return true
}

function claimPathMatches(claimPath: ClaimPath, presentPath: Array<string | number>): boolean {
  return claimPath.length === presentPath.length && segmentsMatch(claimPath, presentPath, claimPath.length)
}

function isArrayElementDigest(value: unknown): value is { [SD_LIST_KEY]: string } {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === 1 &&
    typeof (value as Record<string, unknown>)[SD_LIST_KEY] === 'string'
  )
}

// biome-ignore lint/suspicious/noPrototypeBuiltins: `Object.hasOwn` is not in the ES2020 lib this package targets
const hasOwn = (record: object, key: string) => Object.prototype.hasOwnProperty.call(record, key)

// The digests are untrusted, so one such as `constructor` must not select an inherited property
function findDisclosure(disclosures: Record<string, Disclosure>, digest: unknown): Disclosure | undefined {
  return typeof digest === 'string' && hasOwn(disclosures, digest) ? disclosures[digest] : undefined
}

function collectPresentClaims(payload: Record<string, unknown>, disclosures: Record<string, Disclosure>) {
  const claims: PresentClaim[] = []

  const visit = (node: unknown, path: Array<string | number>) => {
    if (typeof node !== 'object' || node === null) return

    if (Array.isArray(node)) {
      node.forEach((element, index) => {
        if (isArrayElementDigest(element)) {
          const disclosure = findDisclosure(disclosures, element[SD_LIST_KEY])
          if (!disclosure) {
            // SD-JWT VC draft -28 Section 5.6: a path selects an element that is not disclosed too
            claims.push({ path: [...path, index], isSd: true, isUndisclosed: true })
            return
          }
          claims.push({ path: [...path, index], isSd: true })
          visit(disclosure.value, [...path, index])
        } else {
          claims.push({ path: [...path, index], isSd: false })
          visit(element, [...path, index])
        }
      })
      return
    }

    const record = node as Record<string, unknown>
    for (const [key, value] of Object.entries(record)) {
      if (key === SD_DIGEST || (path.length === 0 && key === '_sd_alg')) continue
      claims.push({ path: [...path, key], isSd: false })
      visit(value, [...path, key])
    }

    const digests = Array.isArray(record[SD_DIGEST]) ? record[SD_DIGEST] : []
    for (const digest of digests) {
      const disclosure = findDisclosure(disclosures, digest)
      if (!disclosure || typeof disclosure.key !== 'string') continue
      claims.push({ path: [...path, disclosure.key], isSd: true })
      visit(disclosure.value, [...path, disclosure.key])
    }
  }

  visit(payload, [])
  return claims
}

type ClaimStatus = 'present' | 'missing' | 'undisclosed'

function childEntries(node: unknown, segment: ClaimPath[number], disclosures: Record<string, Disclosure>) {
  const present: Array<{ index: string | number; value: unknown }> = []
  let hidden = false

  if (typeof segment !== 'string') {
    if (!Array.isArray(node)) return { present, hidden }
    node.forEach((element, index) => {
      if (segment !== null && segment !== index) return
      if (!isArrayElementDigest(element)) {
        present.push({ index, value: element })
        return
      }
      const disclosure = findDisclosure(disclosures, element[SD_LIST_KEY])
      if (disclosure) present.push({ index, value: disclosure.value })
      else hidden = true
    })
    return { present, hidden }
  }

  if (typeof node !== 'object' || node === null || Array.isArray(node)) return { present, hidden }
  const record = node as Record<string, unknown>
  if (segment !== SD_DIGEST && hasOwn(record, segment)) {
    present.push({ index: segment, value: record[segment] })
  }

  const digests = Array.isArray(record[SD_DIGEST]) ? record[SD_DIGEST] : []
  for (const digest of digests) {
    const disclosure = findDisclosure(disclosures, digest)
    if (!disclosure) hidden = true
    else if (disclosure.key === segment) present.push({ index: segment, value: disclosure.value })
  }
  return { present, hidden }
}

function mandatoryClaimStatus(
  claim: Claim,
  metadataClaims: Claim[],
  packedPayload: Record<string, unknown>,
  disclosures: Record<string, Disclosure>
): ClaimStatus {
  const isNeverSd = (path: Array<string | number>) =>
    metadataClaims.some((mc) => mc.sd === 'never' && claimPathMatches(mc.path, path))

  const walk = (node: unknown, path: Array<string | number>): ClaimStatus => {
    if (path.length === claim.path.length) return 'present'

    const segment = claim.path[path.length]
    const { present, hidden } = childEntries(node, segment, disclosures)
    let status: ClaimStatus = 'present'
    for (const child of present) {
      const childStatus = walk(child.value, [...path, child.index])
      if (childStatus === 'missing') return 'missing'
      if (childStatus === 'undisclosed') status = 'undisclosed'
    }

    if (segment === null) {
      if (!Array.isArray(node)) return 'missing'
      return present.length === 0 && hidden ? 'undisclosed' : status
    }
    if (present.length > 0) return status
    if (!hidden) return 'missing'

    // A hidden digest in an object can be of any key, but not of one that must not be selectively disclosable
    return typeof segment === 'string' && isNeverSd([...path, segment]) ? 'missing' : 'undisclosed'
  }

  return walk(packedPayload, [])
}

/**
 * The path to report a claim with: an index is kept when the metadata names it, and null stands for the other elements
 * of an array. The number of reported paths then does not grow with the length of an array.
 */
function toCanonicalClaimPath(path: Array<string | number>, metadataClaims: Claim[]): ClaimPath {
  const isNamed = (idx: number) =>
    metadataClaims.some((mc) => mc.path[idx] === path[idx] && segmentsMatch(mc.path, path, idx))

  return path.map((seg, idx) => (typeof seg === 'number' && !isNamed(idx) ? null : seg))
}

function createClaimPathSet() {
  const paths = new Map<string, ClaimPath>()
  return {
    add: (path: ClaimPath) => paths.set(JSON.stringify(path), path),
    has: (path: ClaimPath) => paths.has(JSON.stringify(path)),
    values: () => Array.from(paths.values()),
  }
}

/**
 * Verifies the claims of an SD-JWT VC against type metadata.
 *
 * An array element that is not disclosed counts as selectively disclosable (SD-JWT VC draft -28 Section 5.6). A decoy
 * digest cannot be told apart from one, so an issuer must not add decoy digests to an array whose elements have
 * `sd: 'never'`: they are reported in `invalidSelectivelyDisclosableClaims`.
 *
 * A path that does not fit the credential, such as an index into a string, selects nothing and is only reported when
 * the claim is mandatory. Section 5.6.1.2 makes it an error for every claim.
 *
 * @param typeMetadata The type metadata to verify against. When it extends other type metadata, pass the merged
 * type metadata of the resolved chain.
 * @param packedPayload The payload of the SD-JWT VC as issued, with the `_sd` digests still in place. The payload
 * returned by `verify` is unpacked and cannot be used here.
 * @param disclosures The disclosures of the SD-JWT VC, keyed by their digest.
 */
export function verifyClaimsAgainstTypeMetadata(
  typeMetadata: TypeMetadataFormat,
  packedPayload: Record<string, unknown>,
  disclosures: Record<string, Disclosure>
): TypeMetadataVerificationResult {
  const metadataClaims = typeMetadata.claims ?? []
  const presentClaims = collectPresentClaims(packedPayload, disclosures)

  const extraClaims = createClaimPathSet()
  const missingMandatoryClaims = createClaimPathSet()
  const undisclosedMandatoryClaims = createClaimPathSet()
  const invalidNonSelectivelyDisclosableClaims = createClaimPathSet()
  const invalidSelectivelyDisclosableClaims = createClaimPathSet()

  const hasDeclaredChildren = (path: Array<string | number>, length: number) =>
    metadataClaims.some((mc) => mc.path.length > length && segmentsMatch(mc.path, path, length))

  const isCovered = (path: Array<string | number>) => {
    if (REGISTERED_CLAIMS.includes(String(path[0])) && !metadataClaims.some((mc) => mc.path[0] === path[0])) {
      return true
    }

    return metadataClaims.some(
      (mc) =>
        (path.length < mc.path.length && segmentsMatch(mc.path, path, path.length)) ||
        (path.length > mc.path.length &&
          segmentsMatch(mc.path, path, mc.path.length) &&
          !hasDeclaredChildren(path, mc.path.length))
    )
  }

  for (const presentClaim of presentClaims) {
    const matchingMetadataClaims = metadataClaims.filter((mc) => claimPathMatches(mc.path, presentClaim.path))

    if (matchingMetadataClaims.length === 0) {
      if (typeMetadata.claims && !presentClaim.isUndisclosed && !isCovered(presentClaim.path)) {
        extraClaims.add(toCanonicalClaimPath(presentClaim.path, metadataClaims))
      }
      continue
    }

    for (const metadataClaim of matchingMetadataClaims) {
      if (metadataClaim.sd === 'always' && !presentClaim.isSd) {
        invalidNonSelectivelyDisclosableClaims.add(metadataClaim.path)
      } else if (metadataClaim.sd === 'never' && presentClaim.isSd) {
        invalidSelectivelyDisclosableClaims.add(metadataClaim.path)
      }
    }
  }

  for (const metadataClaim of metadataClaims) {
    if (!metadataClaim.mandatory) continue
    const status = mandatoryClaimStatus(metadataClaim, metadataClaims, packedPayload, disclosures)
    if (status === 'missing') missingMandatoryClaims.add(metadataClaim.path)
    else if (status === 'undisclosed') undisclosedMandatoryClaims.add(metadataClaim.path)
  }

  return {
    // Only the topmost extra claim, without the claims inside it
    extraClaims: extraClaims.values().filter((path) => !path.some((_, idx) => extraClaims.has(path.slice(0, idx)))),
    missingMandatoryClaims: missingMandatoryClaims.values(),
    undisclosedMandatoryClaims: undisclosedMandatoryClaims.values(),
    invalidNonSelectivelyDisclosableClaims: invalidNonSelectivelyDisclosableClaims.values(),
    invalidSelectivelyDisclosableClaims: invalidSelectivelyDisclosableClaims.values(),
  }
}
