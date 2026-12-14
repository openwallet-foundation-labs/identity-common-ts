import { describe, expect, it } from 'vitest'
import { PROVIDED_ATTESTATIONS_CODES as CODES, checkProvidedAttestations, credential } from '../index'

const PID_VCT = 'urn:eudi:pid:1'
const PID_DOCTYPE = 'eu.europa.ec.eudi.pid.1'
const DIPLOMA_TYPE = ['VerifiableCredential', 'UniversityDegreeCredential']

// ETSI TS 119 475 Table 8: `provides_attestations` has the credentials of Table 9 without claims
const providedAttestations = [
  credential().sdJwtMeta([PID_VCT, 'urn:eudi:pid:de:1']).build(),
  credential().mdocMeta(PID_DOCTYPE).build(),
  { format: 'jwt_vc_json', meta: { type_values: [DIPLOMA_TYPE] } },
]

describe('checkProvidedAttestations', () => {
  it('accepts offered credentials of a registered format and type', () => {
    const result = checkProvidedAttestations(
      {
        'eu.europa.ec.eudi.pid.1.sd_jwt': { format: 'dc+sd-jwt', vct: PID_VCT },
        'eu.europa.ec.eudi.pid.1.mdoc': { format: 'mso_mdoc', doctype: PID_DOCTYPE },
        diploma: { format: 'jwt_vc_json', credential_definition: { type: DIPLOMA_TYPE } },
      },
      providedAttestations
    )
    expect(result).toEqual({ valid: true, issues: [] })
  })

  it('reports an offered credential of a format that is not registered, at its format', () => {
    const result = checkProvidedAttestations({ pid: { format: 'vc+sd-jwt', vct: PID_VCT } }, providedAttestations)
    expect(result).toEqual({
      valid: false,
      issues: [
        {
          severity: 'error',
          code: CODES.ATTESTATION_NOT_REGISTERED,
          path: ['pid', 'format'],
          message: 'Credential configuration pid is a vc+sd-jwt credential, and none of this format is registered',
        },
      ],
    })
  })

  it('reports an offered credential of a type that is not registered, at its type', () => {
    const result = checkProvidedAttestations(
      {
        pid: { format: 'dc+sd-jwt', vct: PID_VCT },
        mdl: { format: 'mso_mdoc', doctype: 'org.iso.18013.5.1.mDL' },
        badge: { format: 'jwt_vc_json', credential_definition: { type: ['VerifiableCredential'] } },
        other: { format: 'dc+sd-jwt', vct: 'urn:example:other' },
      },
      providedAttestations
    )
    expect(result.valid).toBe(false)
    expect(result.issues.map(({ code, path }) => ({ code, path }))).toEqual([
      { code: CODES.ATTESTATION_NOT_REGISTERED, path: ['mdl', 'doctype'] },
      { code: CODES.ATTESTATION_NOT_REGISTERED, path: ['badge', 'credential_definition', 'type'] },
      { code: CODES.ATTESTATION_NOT_REGISTERED, path: ['other', 'vct'] },
    ])
    expect(result.issues[0]?.message).toBe(
      'Credential configuration mdl is a mso_mdoc credential with meta {"doctype_value":"org.iso.18013.5.1.mDL"}, which no registered mso_mdoc attestation covers'
    )
  })

  it('does not let an offered credential without a type match a registered one with a type', () => {
    const result = checkProvidedAttestations({ pid: { format: 'dc+sd-jwt' } }, providedAttestations)
    expect(result.issues.map(({ path }) => path)).toEqual([['pid']])
  })

  it('reports every offered credential when nothing is registered', () => {
    const result = checkProvidedAttestations({ pid: { format: 'dc+sd-jwt', vct: PID_VCT } })
    expect(result.issues.map(({ path }) => path)).toEqual([['pid', 'format']])
  })

  it('escapes the values of the issuer metadata in the message', () => {
    const result = checkProvidedAttestations({ 'pid\nforged': { format: 'x\ny' } }, providedAttestations)
    expect(result.issues[0]?.message).toBe(
      'Credential configuration pid\\nforged is a x\\ny credential, and none of this format is registered'
    )
  })
})
