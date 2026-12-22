import { describe, expect, it } from 'vitest'
import { runClaimsQuery } from '../../dcql-parser/dcql-claims-query-result.js'
import { DcqlNotDisclosed } from '../../u-dcql.js'

const namespacesExample = {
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

const claimsExample = {
  name: 'Arthur Dent',
  address: {
    street_address: '42 Market Street',
    locality: 'Milliways',
    postal_code: '12345',
  },
  degrees: [
    {
      type: 'Bachelor of Science',
      university: 'University of Betelgeuse',
    },
    {
      type: 'Master of Science',
      university: 'University of Katala',
    },
  ],
  nationalities: ['British', 'Betelgeusian'],
}

describe('Run Claims Query', () => {
  it('reports the issues of the claims of each failed claim set only', () => {
    const result = runClaimsQuery(
      {
        format: 'dc+sd-jwt',
        id: 'sd_jwt',
        multiple: false,
        require_cryptographic_holder_binding: true,
        claims: [
          { id: 'name', path: ['name'], values: ['Ford Prefect'] },
          { id: 'locality', path: ['address', 'locality'] },
          { id: 'birthdate', path: ['birthdate'] },
        ],
        claim_sets: [['name', 'locality'], ['birthdate']],
      },
      {
        credential: {
          credential_format: 'dc+sd-jwt',
          vct: 'https://example.com/pid',
          claims: claimsExample,
          cryptographic_holder_binding: true,
        },
        presentation: false,
      }
    )

    expect(result.failed_claim_sets).toStrictEqual([
      {
        success: false,
        claim_set_index: 0,
        failed_claim_indexes: [0],
        valid_claim_indexes: [1],
        issues: [
          {
            severity: 'error',
            code: 'claim_values_mismatch',
            path: ['claims', 'name'],
            message: "Expected claim 'name' to be 'Ford Prefect'",
            context: { actual: 'Arthur Dent', expected: ['Ford Prefect'] },
          },
        ],
      },
      {
        success: false,
        claim_set_index: 1,
        failed_claim_indexes: [2],
        valid_claim_indexes: undefined,
        issues: [
          {
            severity: 'error',
            code: 'claims_path_not_found',
            path: ['claims', 'birthdate'],
            message: "Expected claim 'birthdate' to be defined",
          },
        ],
      },
    ])
  })

  it('reports one issue for an array of which no element matches, and for an empty array', () => {
    const run = (path: [string, ...(string | null)[]], values?: [string, ...string[]], claims = claimsExample) =>
      runClaimsQuery(
        {
          format: 'dc+sd-jwt',
          id: 'sd_jwt',
          multiple: false,
          require_cryptographic_holder_binding: true,
          claims: [{ path, values }],
        },
        {
          credential: {
            credential_format: 'dc+sd-jwt',
            vct: 'https://example.com/pid',
            claims,
            cryptographic_holder_binding: true,
          },
          presentation: false,
        }
      ).failed_claims?.flatMap((claim) => claim.issues)

    expect(run(['nationalities', null], ['Dutch'])).toStrictEqual([
      {
        severity: 'error',
        code: 'claim_values_mismatch',
        path: ['claims', 'nationalities'],
        message: "Expected claim 'nationalities'.null to be 'Dutch'",
        context: { actual: ['British', 'Betelgeusian'], expected: ['Dutch'] },
      },
    ])
    expect(run(['degrees', null, 'grade'])).toStrictEqual([
      {
        severity: 'error',
        code: 'claims_path_not_found',
        path: ['claims', 'degrees'],
        message: "Expected claim 'degrees'.null.'grade' to be defined",
      },
    ])
    // OpenID4VP 1.0 Section 7.1.1: selecting no element is an error
    expect(run(['nationalities', null], undefined, { ...claimsExample, nationalities: [] })).toStrictEqual([
      {
        severity: 'error',
        code: 'claims_path_not_found',
        path: ['claims', 'nationalities'],
        message: "Expected any element in array 'nationalities'.null to match, but the array is empty",
      },
    ])
  })

  it('mso_mdoc without claims and claim sets', () => {
    const result = runClaimsQuery(
      { format: 'mso_mdoc', id: 'mso_mdoc', multiple: false, require_cryptographic_holder_binding: true },
      {
        credential: {
          credential_format: 'mso_mdoc',
          namespaces: namespacesExample,
          doctype: 'org.iso.18013.5.1',
          cryptographic_holder_binding: true,
        },
        presentation: false,
      }
    )

    expect(result).toStrictEqual({
      success: true,
      valid_claims: undefined,
      failed_claims: undefined,
      valid_claim_sets: [
        {
          claim_set_index: undefined,
          output: {},
          success: true,
          valid_claim_indexes: undefined,
        },
      ],
      failed_claim_sets: undefined,
    })
  })

  it('mso_mdoc with valid claims and without claim sets', () => {
    const result = runClaimsQuery(
      {
        format: 'mso_mdoc',
        require_cryptographic_holder_binding: true,
        id: 'mso_mdoc',
        multiple: false,
        claims: [
          {
            path: ['org.iso.18013.5.1', 'given_name'],
          },
          {
            path: ['org.iso.18013.5.1', 'family_name'],
            values: ['Dent'],
          },
        ],
      },
      {
        credential: {
          cryptographic_holder_binding: true,
          credential_format: 'mso_mdoc',
          namespaces: namespacesExample,
          doctype: 'org.iso.18013.5.1.mDL',
        },
        presentation: false,
      }
    )

    expect(result).toStrictEqual({
      success: true,
      failed_claim_sets: undefined,
      valid_claim_sets: [
        {
          success: true,
          output: {
            'org.iso.18013.5.1': { given_name: 'Arthur', family_name: 'Dent' },
          },
          valid_claim_indexes: [0, 1],
          claim_set_index: undefined,
        },
      ],
      valid_claims: [
        {
          success: true,
          claim_id: undefined,
          claim_index: 0,
          output: { 'org.iso.18013.5.1': { given_name: 'Arthur' } },
        },
        {
          success: true,
          claim_id: undefined,
          claim_index: 1,
          output: { 'org.iso.18013.5.1': { family_name: 'Dent' } },
        },
      ],
      failed_claims: undefined,
    })
  })

  it('mso_mdoc with valid/failed claims and without claim sets', () => {
    const result = runClaimsQuery(
      {
        format: 'mso_mdoc',
        id: 'mso_mdoc',
        multiple: false,
        require_cryptographic_holder_binding: true,
        claims: [
          {
            path: ['org.iso.18013.5.1', 'given_name'],
          },
          {
            path: ['org.iso.18013.5.1', 'family_name'],
            values: ['Shakira'],
          },
        ],
      },
      {
        credential: {
          cryptographic_holder_binding: true,
          credential_format: 'mso_mdoc',
          namespaces: namespacesExample,
          doctype: 'org.iso.18013.5.1.mDL',
        },
        presentation: false,
      }
    )

    expect(result).toStrictEqual({
      success: false,
      failed_claim_sets: [
        {
          success: false,
          claim_set_index: undefined,
          issues: [
            {
              severity: 'error',
              code: 'claim_values_mismatch',
              path: ['namespaces', 'org.iso.18013.5.1', 'family_name'],
              message: "Expected claim 'org.iso.18013.5.1'.'family_name' to be 'Shakira'",
              context: { actual: 'Dent', expected: ['Shakira'] },
            },
          ],
          valid_claim_indexes: [0],
          failed_claim_indexes: [1],
        },
      ],
      valid_claims: [
        {
          success: true,
          claim_index: 0,
          claim_id: undefined,
          output: { 'org.iso.18013.5.1': { given_name: 'Arthur' } },
        },
      ],
      failed_claims: [
        {
          success: false,
          claim_index: 1,
          claim_id: undefined,
          issues: [
            {
              severity: 'error',
              code: 'claim_values_mismatch',
              path: ['namespaces', 'org.iso.18013.5.1', 'family_name'],
              message: "Expected claim 'org.iso.18013.5.1'.'family_name' to be 'Shakira'",
              context: { actual: 'Dent', expected: ['Shakira'] },
            },
          ],
        },
      ],
    })
  })

  it('dc+sd-jwt without claims and claim sets', () => {
    const result = runClaimsQuery(
      { format: 'dc+sd-jwt', id: 'dc-sd-jwt', multiple: false, require_cryptographic_holder_binding: true },
      {
        credential: {
          cryptographic_holder_binding: true,
          credential_format: 'dc+sd-jwt',
          claims: claimsExample,
          vct: 'SdJwtVc',
        },
        presentation: false,
      }
    )

    expect(result).toStrictEqual({
      success: true,
      valid_claims: undefined,
      failed_claims: undefined,
      valid_claim_sets: [
        {
          claim_set_index: undefined,
          output: {},
          success: true,
          valid_claim_indexes: undefined,
        },
      ],
      failed_claim_sets: undefined,
    })
  })

  it('dc+sd-jwt with valid claims and without claim sets', () => {
    const result = runClaimsQuery(
      {
        format: 'dc+sd-jwt',
        require_cryptographic_holder_binding: true,
        id: 'dc-sd-jwt',
        multiple: false,
        claims: [
          {
            path: ['name'],
          },
          {
            path: ['address', 'street_address'],
            values: ['42 Market Street'],
          },
          {
            path: ['degrees', 1, 'type'],
          },
          {
            path: ['degrees', null, 'university'],
            values: ['University of Betelgeuse'],
          },
          {
            path: ['degrees', null],
          },
        ],
      },
      {
        credential: {
          credential_format: 'dc+sd-jwt',
          cryptographic_holder_binding: true,
          claims: claimsExample,
          vct: 'SdJwtVc',
        },
        presentation: false,
      }
    )

    expect(result).toStrictEqual({
      success: true,
      failed_claim_sets: undefined,
      valid_claim_sets: [
        {
          success: true,
          claim_set_index: undefined,
          output: {
            name: 'Arthur Dent',
            address: {
              street_address: '42 Market Street',
            },
            degrees: [
              {
                university: 'University of Betelgeuse',
                type: 'Bachelor of Science',
              },
              {
                type: 'Master of Science',
                university: 'University of Katala',
              },
            ],
          },
          valid_claim_indexes: [0, 1, 2, 3, 4],
        },
      ],
      valid_claims: [
        {
          success: true,
          claim_index: 0,
          claim_id: undefined,
          output: {
            name: 'Arthur Dent',
          },
        },
        {
          success: true,
          claim_index: 1,
          claim_id: undefined,
          output: {
            address: {
              street_address: '42 Market Street',
            },
          },
        },
        {
          success: true,
          claim_index: 2,
          claim_id: undefined,
          output: {
            degrees: [
              DcqlNotDisclosed,
              {
                type: 'Master of Science',
              },
            ],
          },
        },
        {
          success: true,
          claim_index: 3,
          claim_id: undefined,
          output: {
            degrees: [
              {
                university: 'University of Betelgeuse',
              },
              DcqlNotDisclosed,
            ],
          },
        },
        {
          success: true,
          claim_index: 4,
          claim_id: undefined,
          output: {
            degrees: [
              {
                type: 'Bachelor of Science',
                university: 'University of Betelgeuse',
              },
              {
                type: 'Master of Science',
                university: 'University of Katala',
              },
            ],
          },
        },
      ],
      failed_claims: undefined,
    })
  })

  it('dc+sd-jwt with invalid nested claims for first claim set', () => {
    const result = runClaimsQuery(
      {
        format: 'dc+sd-jwt',
        id: 'dc-sd-jwt',
        multiple: false,
        claims: [
          {
            id: '0',
            path: ['name'],
          },
          {
            id: '1',
            path: ['address', 'street_address'],
            values: ['42 Market Street'],
          },
          {
            id: '2',
            path: ['degrees', 1, 'type'],
            values: ['RandomType'],
          },
          {
            id: '3',
            path: ['degrees', null, 'university'],
            values: ['University of Betelgeuse'],
          },
          {
            id: '4',
            path: ['degrees', null],
          },
        ],
        require_cryptographic_holder_binding: true,
        claim_sets: [
          ['0', '1', '2', '3', '4'],
          ['0', '1', '3', '4'],
        ],
      },
      {
        credential: {
          cryptographic_holder_binding: true,
          credential_format: 'dc+sd-jwt',
          claims: claimsExample,
          vct: 'SdJwtVc',
        },
        presentation: false,
      }
    )

    expect(result).toStrictEqual({
      success: true,
      failed_claim_sets: [
        {
          success: false,
          claim_set_index: 0,
          issues: [
            {
              severity: 'error',
              code: 'claim_values_mismatch',
              path: ['claims', 'degrees', 1, 'type'],
              message: "Expected claim 'degrees'.1.'type' to be 'RandomType'",
              context: { actual: 'Master of Science', expected: ['RandomType'] },
            },
          ],
          valid_claim_indexes: [0, 1, 3, 4],
          failed_claim_indexes: [2],
        },
      ],
      valid_claim_sets: [
        {
          success: true,
          claim_set_index: 1,
          output: {
            name: 'Arthur Dent',
            address: {
              street_address: '42 Market Street',
            },
            degrees: [
              {
                university: 'University of Betelgeuse',
                type: 'Bachelor of Science',
              },
              {
                type: 'Master of Science',
                university: 'University of Katala',
              },
            ],
          },
          valid_claim_indexes: [0, 1, 3, 4],
        },
      ],
      valid_claims: [
        {
          success: true,
          claim_index: 0,
          claim_id: '0',
          output: {
            name: 'Arthur Dent',
          },
        },
        {
          success: true,
          claim_index: 1,
          claim_id: '1',
          output: {
            address: {
              street_address: '42 Market Street',
            },
          },
        },
        {
          success: true,
          claim_index: 3,
          claim_id: '3',
          output: {
            degrees: [
              {
                university: 'University of Betelgeuse',
              },
              DcqlNotDisclosed,
            ],
          },
        },
        {
          success: true,
          claim_index: 4,
          claim_id: '4',
          output: {
            degrees: [
              {
                type: 'Bachelor of Science',
                university: 'University of Betelgeuse',
              },
              {
                type: 'Master of Science',
                university: 'University of Katala',
              },
            ],
          },
        },
      ],
      failed_claims: [
        {
          success: false,
          claim_index: 2,
          claim_id: '2',
          issues: [
            {
              severity: 'error',
              code: 'claim_values_mismatch',
              path: ['claims', 'degrees', 1, 'type'],
              message: "Expected claim 'degrees'.1.'type' to be 'RandomType'",
              context: { actual: 'Master of Science', expected: ['RandomType'] },
            },
          ],
        },
      ],
    })
  })

  it('dc+sd-jwt with disjoint array claims preserving DcqlNotDisclosed in claim set output', () => {
    const credential = {
      list: ['first', null, 'third', 'fourth'],
    }

    const result = runClaimsQuery(
      {
        format: 'dc+sd-jwt',
        id: 'dc_sd_jwt',
        multiple: false,
        require_cryptographic_holder_binding: true,
        claims: [
          {
            id: 'c1',
            path: ['list', 1],
          },
          {
            id: 'c2',
            path: ['list', 3],
          },
        ],
      },
      {
        credential: {
          credential_format: 'dc+sd-jwt',
          cryptographic_holder_binding: true,
          claims: credential,
          vct: 'SdJwtVc',
        },
        presentation: false,
      }
    )

    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.valid_claim_sets[0].output).toStrictEqual({
        list: [DcqlNotDisclosed, null, DcqlNotDisclosed, 'fourth'],
      })
      const list = (result.valid_claim_sets[0].output as { list: unknown[] }).list
      expect(0 in list).toBe(true)
      expect(1 in list).toBe(true)
      expect(2 in list).toBe(true)
      expect(3 in list).toBe(true)
    }
  })
})
