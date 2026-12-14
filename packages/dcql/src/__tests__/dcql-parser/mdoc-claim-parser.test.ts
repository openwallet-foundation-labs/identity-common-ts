import { describe, expect, it } from 'vitest'
import { getMdocClaimParser } from '../../dcql-parser/dcql-claims-query-result.js'

const claimsPathPointerExample = {
  'org.iso.18013.5.1': {
    given_name: 'Arthur',
    family_name: 'Dent',
    driving_privileges: [
      {
        name: 'something',
      },
    ],
  },
}

describe('Mdoc Claim Parser', () => {
  it('name', () => {
    const parser = getMdocClaimParser({ path: ['org.iso.18013.5.1', 'given_name'] })
    const res = parser.parse(claimsPathPointerExample)

    expect(res).toEqual({ 'org.iso.18013.5.1': { given_name: 'Arthur' } })
  })

  it('driving privileges', (_t) => {
    const parser = getMdocClaimParser({ path: ['org.iso.18013.5.1', 'driving_privileges'] })
    const res = parser.parse(claimsPathPointerExample)

    expect(res).toEqual({
      'org.iso.18013.5.1': {
        driving_privileges: [
          {
            name: 'something',
          },
        ],
      },
    })
  })

  it('shows error for missing namespace', () => {
    const parser = getMdocClaimParser({ path: ['custom.namespace', 'driving_privileges'] })
    const res = parser.safeParse(claimsPathPointerExample)

    expect(res.error?.issues[0].message).toEqual("Expected claim 'custom.namespace'.'driving_privileges' to be defined")
  })

  it('shows error for correct namespace but missing claim', () => {
    const parser = getMdocClaimParser({ path: ['org.iso.18013.5.1', 'driving_privileges2'] })
    const res = parser.safeParse(claimsPathPointerExample)

    expect(res.error?.issues[0].message).toEqual(
      "Expected claim 'org.iso.18013.5.1'.'driving_privileges2' to be defined"
    )
  })

  it('shows error for present namespace and claim, but incorrect value', () => {
    const parser = getMdocClaimParser({ path: ['org.iso.18013.5.1', 'family_name'], values: ['NotDent', 'WhyDent'] })
    const res = parser.safeParse(claimsPathPointerExample)

    expect(res.error?.issues[0].message).toEqual(
      "Expected claim 'org.iso.18013.5.1'.'family_name' to be 'NotDent' | 'WhyDent'"
    )
  })

  it('does not resolve a key inherited from Object.prototype as a claim', () => {
    const parser = getMdocClaimParser({ path: ['org.iso.18013.5.1', 'constructor'] })
    const res = parser.safeParse(claimsPathPointerExample)

    expect(res.error?.issues).toMatchObject([
      {
        path: ['org.iso.18013.5.1', 'constructor'],
        message: "Expected claim 'org.iso.18013.5.1'.'constructor' to be defined",
      },
    ])
  })
})
