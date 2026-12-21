import Crypto from 'node:crypto'
import { readFileSync } from 'node:fs'
import { hasher as digest } from '@owf/crypto'
import { base64url } from '@owf/identity-common'
import type { Jwk, VerifyJwsCallback } from '@owf/jose'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest'
import { SdJwtVcInstance } from '..'

type Vector = {
  id: string
  layer: string
  expected: 'accept' | 'reject'
  presentation: string
  status_list?: { uri: string; response: string | null }
}

const vectorsFile = JSON.parse(
  readFileSync(new URL('./polaris-negative-vectors/vectors.json', import.meta.url), 'utf8')
) as { settings: Record<string, any>; vectors: Vector[] }
const { settings } = vectorsFile

// Each vector's `clauses` field names the specification sections its verdict rests on.
// The layers this package verifies. The issuer key is the one in settings.issuer_jwks.
const layers = ['control', 'jose', 'sd-jwt', 'sd-jwt-vc', 'openid4vp', 'status-list']
const vectors = vectorsFile.vectors.filter((vector) => layers.includes(vector.layer))
const controls = vectors.filter((vector) => vector.expected === 'accept')
const refused = vectors.filter((vector) => vector.expected === 'reject')

// The first line of the error each vector is refused with
const reasons: Record<string, string> = {
  'issuer-crit': 'Invalid JWS crit header parameter',
  'kb-crit': 'Invalid JWS crit header parameter',
  'kb-aud-array': 'Invalid Key Binding JWT',
  'kb-aud-no-prefix': 'Verify Error: Invalid Key Binding JWT.',
  'digest-twice': 'Duplicate digest found in SD-JWT payload',
  'claim-overwrite': 'Disclosed claim name "given_name" conflicts with existing payload key',
  'disclosed-exp': 'Protected claims must not be selectively disclosed: exp',
  'disclosed-iss': 'Protected claims must not be selectively disclosed: iss',
  'disclosure-four-elements': 'Invalid disclosure data',
  'disclosure-named-sd': 'Reserved disclosure claim name "_sd" is not allowed',
  'kb-typ-jwt': 'Invalid Key Binding JWT',
  'kb-alg-none': 'Unable to parse the JWS, it does not have a signature. An unsecured JWS is not supported.',
  'kb-alg-hs256':
    "Verify Error: Invalid Key Binding JWT. The JWS uses the symmetric algorithm 'HS256'. Set 'allowSymmetricAlgorithms' if a MAC is expected here.",
  'kb-iat-nan': 'Unable to decode the JWT payload, it is not valid base64url encoded JSON',
  'kb-exp-string': 'Invalid Key Binding JWT',
  'issuer-sig-der': 'Verify Error: Invalid JWT Signature.',
  'kb-aud-missing': 'Invalid Key Binding JWT',
  'kb-nonce-missing': 'Invalid Key Binding JWT',
  'status-list-unreachable': 'The status list could not be fetched: fetch failed',
  'status-list-not-a-token':
    'Status List JWT verification failed: Unable to parse the JWS, a compact JWS must consist of exactly three parts',
  'status-list-lst-truncated': 'Status List JWT verification failed: The status list cannot be decompressed',
  'status-list-wrong-key': 'Status List JWT verification failed: Error during verification of the Status List Token.',
  'status-list-no-authority':
    'Status List JWT verification failed: Error during verification of the Status List Token.',
  'status-list-expired': 'Status List JWT verification failed: Error during verification of the Status List Token.',
  'status-list-index-past-end':
    'Status List JWT verification failed: Index out of bounds: 16 is not an index of a list of 16 statuses',
}

// These share their first line with other vectors: the issue of the error or its causes says what failed
const issues: Record<string, { code: string; path: Array<string | number> }> = {
  'kb-aud-array': { code: 'invalid_type', path: ['kbJwt', 'aud'] },
  'kb-aud-missing': { code: 'missing_value', path: ['kbJwt', 'aud'] },
  'kb-exp-string': { code: 'invalid_type', path: ['kbJwt', 'exp'] },
  'kb-nonce-missing': { code: 'missing_value', path: ['kbJwt', 'nonce'] },
  'kb-typ-jwt': { code: 'invalid_typ', path: ['kbJwt', 'typ'] },
  'status-list-wrong-key': { code: 'invalid_signature', path: [] },
  'status-list-no-authority': { code: 'invalid_signature', path: [] },
}

// And these by the rest of the message
const details: Record<string, string> = {
  'status-list-expired': '(expired)',
}

/** The issues of an error and its causes */
const issuesOf = (error: unknown) => {
  const found: unknown[] = []
  for (let current = error as { issues?: unknown[]; cause?: unknown } | undefined; current; ) {
    found.push(...(current.issues ?? []))
    current = current.cause as typeof current
  }
  return found
}

// Each status list vector states what its uri answers: a Status List Token, another body, or nothing
const server = setupServer()
beforeAll(() => server.listen({ onUnhandledFrame: 'error' }))
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

/** Verifies an ES256 signature with `jwk`, and reports it as the key that signed */
const verifyEs256 = (jwk: Jwk, { signingInputBytes, signature }: Parameters<VerifyJwsCallback>[1]) => {
  const key = Crypto.createPublicKey({ key: jwk as Crypto.webcrypto.JsonWebKey, format: 'jwk' })
  return Crypto.verify('sha256', signingInputBytes, { key, dsaEncoding: 'ieee-p1363' }, base64url.decode(signature))
    ? { verified: true as const, signerJwk: jwk }
    : { verified: false as const }
}

const verify = async (vector: Vector) => {
  const statusList = vector.status_list
  if (statusList) {
    server.use(
      http.get(statusList.uri, () =>
        statusList.response === null
          ? HttpResponse.error()
          : new HttpResponse(statusList.response, { headers: { 'content-type': 'application/statuslist+jwt' } })
      )
    )
  }
  const { kty, crv, x, y } = settings.issuer_jwks[0]
  const issuerJwk: Jwk = { kty, crv, x, y }
  const sdJwtVc = new SdJwtVcInstance({
    hasher: digest,
    // The issuer key of the settings, whatever the header names
    verifyJws: (_signer, input) => verifyEs256(issuerJwk, input),
    keyBinding: {
      // The key of the `cnf` claim
      verifyJws: (signer, input) =>
        signer.method === 'jwk' ? verifyEs256(signer.publicJwk, input) : { verified: false },
    },
  })
  return sdJwtVc.verify(vector.presentation, {
    keyBinding: { nonce: settings.nonce, expectedAudience: settings.audience },
    expectedVct: settings.vct,
    currentDate: settings.now,
    skewSeconds: settings.max_skew_seconds,
  })
}

describe('Polaris negative vectors for SD-JWT VC presentations', () => {
  it('runs 3 controls and 25 vectors to refuse, each with its reason', () => {
    expect(controls).toHaveLength(3)
    expect(refused).toHaveLength(25)
    expect(refused.map((vector) => vector.id).sort()).toEqual(Object.keys(reasons).sort())
  })

  it.each(controls)('verifies the control $id', async (vector) => {
    await expect(verify(vector)).resolves.toBeDefined()
  })

  it.each(refused)('refuses $id ($layer)', async (vector) => {
    const error = await verify(vector).then(
      () => undefined,
      (error: unknown) => error
    )
    expect(error).toBeInstanceOf(Error)
    expect((error as Error).message.split('\n')[0]).toBe(reasons[vector.id])
    if (issues[vector.id]) {
      expect(issuesOf(error)).toContainEqual(expect.objectContaining(issues[vector.id]))
    }
    if (details[vector.id]) {
      expect((error as Error).message).toContain(details[vector.id])
    }
  })
})
