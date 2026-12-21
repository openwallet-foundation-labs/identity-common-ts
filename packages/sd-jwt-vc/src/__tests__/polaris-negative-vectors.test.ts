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

// What each vector is refused for: the code and path of the issue of its error
const reasons: Record<string, { code: string; path: Array<string | number> }> = {
  'issuer-crit': { code: 'unsupported_crit', path: ['crit', 0] },
  'kb-crit': { code: 'unsupported_crit', path: ['kbJwt', 'crit', 0] },
  'kb-aud-array': { code: 'invalid_type', path: ['kbJwt', 'aud'] },
  'kb-aud-no-prefix': { code: 'claim_value_mismatch', path: ['kbJwt', 'aud'] },
  'digest-twice': { code: 'duplicate_digest', path: ['_sd'] },
  'claim-overwrite': { code: 'not_allowed', path: ['given_name'] },
  'disclosed-exp': { code: 'not_allowed', path: ['exp'] },
  'disclosed-iss': { code: 'not_allowed', path: ['iss'] },
  'disclosure-four-elements': { code: 'invalid_format', path: ['disclosures', 3] },
  'disclosure-named-sd': { code: 'not_allowed', path: ['disclosures', 3, 1] },
  'kb-typ-jwt': { code: 'invalid_typ', path: ['kbJwt', 'typ'] },
  'kb-alg-none': { code: 'invalid_format', path: ['kbJwt', 'signature'] },
  'kb-alg-hs256': { code: 'invalid_value', path: ['kbJwt', 'alg'] },
  'kb-iat-nan': { code: 'invalid_format', path: ['kbJwt', 'payload'] },
  'kb-exp-string': { code: 'invalid_type', path: ['kbJwt', 'exp'] },
  'issuer-sig-der': { code: 'invalid_signature', path: [] },
  'kb-aud-missing': { code: 'missing_value', path: ['kbJwt', 'aud'] },
  'kb-nonce-missing': { code: 'missing_value', path: ['kbJwt', 'nonce'] },
  'status-list-unreachable': { code: 'fetch_failed', path: [] },
  'status-list-not-a-token': { code: 'invalid_format', path: [] },
  'status-list-lst-truncated': { code: 'invalid_status_list', path: [] },
  'status-list-wrong-key': { code: 'invalid_signature', path: [] },
  'status-list-no-authority': { code: 'invalid_signature', path: [] },
  'status-list-expired': { code: 'expired', path: ['exp'] },
  'status-list-index-past-end': { code: 'index_out_of_range', path: [] },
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
    expect(issuesOf(error)).toContainEqual(expect.objectContaining(reasons[vector.id]))
  })
})
