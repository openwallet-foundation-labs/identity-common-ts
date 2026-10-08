import { hasher as digest, generateSalt, integrity } from '@owf/crypto'
import { type DisclosureFrame, SdJwtInstance } from '@sd-jwt/core'
import { describe, expect, test } from 'vitest'
import { SD_JWT_VC_NON_SELECTIVELY_DISCLOSABLE_CLAIMS, SdJwtVcInstance, type SdJwtVcPayload } from '..'
import { sdJwtIssue } from './helpers/issues'
import { createTestKey } from './helpers/keys'
import { nowInSeconds, statusListUri } from './helpers/status-list'

const vct = 'https://credentials.example.com/identity_credential'
const issuer = createTestKey()
const holder = createTestKey()

const vcInstance = new SdJwtVcInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
  verifyJws: issuer.verifyJws,
})

/**
 * Issues SD-JWTs with the `typ` of an SD-JWT VC but without its rules, the way an issuer that does not
 * follow them would.
 */
const nonConformingIssuer = new SdJwtInstance({
  hasher: digest,
  saltGenerator: generateSalt,
  signJws: issuer.signJws,
  signAlg: 'EdDSA',
})

/** A value for each claim that must not be selectively disclosed, which is valid for an SD-JWT VC. */
const protectedClaimValues = {
  iss: 'https://issuer.example.com',
  nbf: nowInSeconds() - 60,
  exp: nowInSeconds() + 3600,
  cnf: { jwk: holder.publicJwk },
  'vct#integrity': integrity(JSON.stringify({ vct })),
  aka_vcts: ['https://credentials.example.com/identity_credential_v1'],
  status: { status_list: { uri: statusListUri, idx: 0 } },
}

type ProtectedClaim = keyof typeof protectedClaimValues

/** The claims of a credential with `claim`, and a disclosure frame that makes `claim` selectively disclosable. */
const withDisclosedClaim = (claim: ProtectedClaim): [SdJwtVcPayload, DisclosureFrame<SdJwtVcPayload>] => [
  { vct, [claim]: protectedClaimValues[claim] },
  // A computed claim name gives the claims an index signature, for which DisclosureFrame cannot type `_sd`
  { _sd: [claim] } as unknown as DisclosureFrame<SdJwtVcPayload>,
]

describe('claims of an SD-JWT VC that must not be selectively disclosed', () => {
  test('are the claims SD-JWT VC draft 23 lists in Section 2.2.2.3', () => {
    expect(SD_JWT_VC_NON_SELECTIVELY_DISCLOSABLE_CLAIMS).toEqual([
      'iss',
      'nbf',
      'exp',
      'cnf',
      'vct',
      'vct#integrity',
      'aka_vcts',
      'status',
    ])
  })

  test.each(Object.keys(protectedClaimValues) as ProtectedClaim[])(
    'issue rejects a disclosure frame that makes %s selectively disclosable',
    async (claim) => {
      await expect(vcInstance.issue(...withDisclosedClaim(claim))).rejects.toEqual(sdJwtIssue([claim], 'not_allowed'))
    }
  )

  test('issue rejects a disclosure frame that makes vct selectively disclosable', async () => {
    await expect(vcInstance.issue({ vct }, { _sd: ['vct'] })).rejects.toEqual(sdJwtIssue(['vct'], 'not_allowed'))
  })

  test('verify names every protected claim a presentation discloses', async () => {
    const presentation = await nonConformingIssuer.issue(
      { vct, iss: protectedClaimValues.iss, exp: protectedClaimValues.exp },
      { _sd: ['iss', 'exp'] },
      { header: { typ: 'dc+sd-jwt' } }
    )

    const error = await vcInstance.verify(presentation).catch((e: unknown) => e)

    expect(error).toEqual(sdJwtIssue(['iss'], 'not_allowed'))
    expect(error).toEqual(sdJwtIssue(['exp'], 'not_allowed'))
  })
})

describe('claims of an SD-JWT VC that may be selectively disclosed', () => {
  test('issue makes sub and iat selectively disclosable', async () => {
    const credential = await vcInstance.issue({ vct, sub: 'alice', iat: nowInSeconds() }, { _sd: ['sub', 'iat'] })

    expect(await vcInstance.presentableKeys(credential)).toEqual(['iat', 'sub'])
  })

  test('verify accepts a presentation that discloses sub and iat', async () => {
    const credential = await vcInstance.issue({ vct, sub: 'alice', iat: nowInSeconds() }, { _sd: ['sub', 'iat'] })

    const { payload } = await vcInstance.verify(credential)

    expect(payload.sub).toBe('alice')
  })
})
