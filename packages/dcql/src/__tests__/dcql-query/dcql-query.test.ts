import assert from 'node:assert'
import { IdentityError } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import { DcqlValidationError } from '../../dcql-error/e-dcql.js'
import { DcqlPresentationResult } from '../../dcql-presentation/m-dcql-presentation-result.js'
import { DcqlCredentialQuery } from '../../dcql-query/m-dcql-credential-query.js'
import { DcqlQuery } from '../../dcql-query/m-dcql-query.js'
import { DcqlQueryResult } from '../../dcql-query-result/m-dcql-query-result.js'
import type { DcqlMdocCredential, DcqlSdJwtVcCredential, DcqlW3cVcCredential } from '../../u-dcql-credential.js'

/**
 * The following is a non-normative example of a DCQL query that requests
 * a Verifiable Credential in the format mso_mdoc with the claims vehicle_holder and first_name:
 */
const mdocMvrcQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'mso_mdoc' as const,
      meta: { doctype_value: 'org.iso.7367.1.mVRC' },
      require_cryptographic_holder_binding: true,
      claims: [
        { path: ['org.iso.7367.1', 'vehicle_holder'], intent_to_retain: false },
        { path: ['org.iso.18013.5.1', 'first_name'], intent_to_retain: true },
      ],
      trusted_authorities: [
        {
          type: 'aki',
          values: ['one', 'two'],
        },
        {
          type: 'openid_federation',
          values: ['https://federation.com', 'https://agent.com'],
        },
      ],
    },
  ],
} satisfies DcqlQuery.Input

/**
 * The following is a non-normative example of a DCQL query that requests
 * a Verifiable Credential in the format mso_mdoc with the claims vehicle_holder and first_name
 * in the old syntax, leveraging `namespace` and `claim_name`
 */
const mdocNamespaceMvrcQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'mso_mdoc' as const,
      meta: { doctype_value: 'org.iso.7367.1.mVRC' },
      claims: [
        { namespace: 'org.iso.7367.1', claim_name: 'vehicle_holder' },
        { namespace: 'org.iso.18013.5.1', claim_name: 'first_name' },
      ],
      require_cryptographic_holder_binding: false,
    },
  ],
} satisfies DcqlQuery.Input

const mdocMvrc = {
  credential_format: 'mso_mdoc',
  doctype: 'org.iso.7367.1.mVRC',
  namespaces: {
    'org.iso.7367.1': {
      vehicle_holder: 'Martin Auer',
      non_disclosed: 'secret',
    },
    'org.iso.18013.5.1': { first_name: 'Martin Auer' },
  },
  authority: {
    type: 'aki',
    values: ['one'],
  },
  cryptographic_holder_binding: true,
} satisfies DcqlMdocCredential

const exampleMdoc = {
  credential_format: 'mso_mdoc',
  doctype: 'example_doctype',
  namespaces: {
    example_namespaces: {
      example_claim: 'example_value',
    },
  },
  authority: {
    type: 'aki',
    values: ['something'],
  },
  cryptographic_holder_binding: true,
} satisfies DcqlMdocCredential

const sdJwtDcExampleQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'dc+sd-jwt',
      meta: {
        vct_values: ['https://credentials.example.com/identity_credential'],
      },
      claims: [{ path: ['last_name'] }, { path: ['first_name'] }, { path: ['address', 'street_address'] }],
      require_cryptographic_holder_binding: false,
    },
  ],
} satisfies DcqlQuery.Input

const sdJwtDcMultipleExampleQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'dc+sd-jwt',
      multiple: true,
      meta: {
        vct_values: ['https://credentials.example.com/identity_credential'],
      },
      claims: [{ path: ['last_name'] }, { path: ['first_name'] }, { path: ['address', 'street_address'] }],
      require_cryptographic_holder_binding: false,
    },
  ],
} satisfies DcqlQuery.Input

const exampleSdJwtDc = {
  credential_format: 'dc+sd-jwt',
  vct: 'https://credentials.example.com/identity_credential',
  claims: {
    first_name: 'Arthur',
    last_name: 'Dent',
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
        university: 'University of Betelgeuse',
      },
    ],
    nationalities: ['British', 'Betelgeusian'],
  },
  cryptographic_holder_binding: false,
} satisfies DcqlSdJwtVcCredential

const legacySdJwtVcExampleQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'vc+sd-jwt',
      meta: {
        vct_values: ['https://credentials.example.com/identity_credential'],
      },
      claims: [{ path: ['last_name'] }, { path: ['first_name'] }, { path: ['address', 'street_address'] }],
      require_cryptographic_holder_binding: false,
    },
  ],
} satisfies DcqlQuery.Input

const legacySdJwtDcMultipleExampleQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'vc+sd-jwt',
      multiple: true,
      meta: {
        vct_values: ['https://credentials.example.com/identity_credential'],
      },
      claims: [{ path: ['last_name'] }, { path: ['first_name'] }, { path: ['address', 'street_address'] }],
      require_cryptographic_holder_binding: false,
    },
  ],
} satisfies DcqlQuery.Input

const exampleLegacySdJwtVc = {
  credential_format: 'vc+sd-jwt',
  vct: 'https://credentials.example.com/identity_credential',
  claims: {
    first_name: 'Arthur',
    last_name: 'Dent',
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
        university: 'University of Betelgeuse',
      },
    ],
    nationalities: ['British', 'Betelgeusian'],
  },
  cryptographic_holder_binding: false,
} satisfies DcqlSdJwtVcCredential

/**
 * The following is a non-normative example of a DCQL query that requests
 * a Verifiable Credential in the format mso_mdoc with the claims vehicle_holder and first_name:
 */
const w3cLdpVcQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'ldp_vc',
      meta: {
        type_values: [
          ['https://example.org/examples#AlumniCredential', 'https://example.org/examples#BachelorDegree'],
          [
            'https://www.w3.org/2018/credentials#VerifiableCredential',
            'https://example.org/examples#UniversityDegreeCredential',
          ],
        ],
      },
      claims: [
        {
          path: ['last_name'],
        },
        { path: ['first_name'] },
        { path: ['address', 'street_address'] },
      ],
      require_cryptographic_holder_binding: false,
    },
  ],
} satisfies DcqlQuery.Input

const exampleW3cLdpVc = {
  credential_format: 'ldp_vc',
  type: [
    'https://www.w3.org/2018/credentials#VerifiableCredential',
    'https://example.org/examples#AlumniCredential',
    'https://example.org/examples#BachelorDegree',
  ],
  claims: {
    first_name: 'Arthur',
    last_name: 'Dent',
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
        university: 'University of Betelgeuse',
      },
    ],
    nationalities: ['British', 'Betelgeusian'],
  },
  cryptographic_holder_binding: false,
} satisfies DcqlW3cVcCredential

const sdJwtVcQuery = {
  credentials: [
    {
      id: 'my_credential',
      format: 'vc+sd-jwt',
      meta: {
        type_values: [
          ['https://example.org/examples#AlumniCredential', 'https://example.org/examples#BachelorDegree'],
          ['https://www.w3.org/ns/credentials/v2', 'https://example.org/examples#UniversityDegreeCredential'],
        ],
      },
      claims: [
        {
          path: ['last_name'],
        },
        { path: ['first_name'] },
        { path: ['address', 'street_address'] },
      ],
    },
  ],
} satisfies DcqlQuery.Input

const exampleSdJwtVc = {
  credential_format: 'vc+sd-jwt',
  type: [
    'https://www.w3.org/ns/credentials/v2',
    'https://example.org/examples#AlumniCredential',
    'https://example.org/examples#BachelorDegree',
  ],
  claims: {
    first_name: 'Arthur',
    last_name: 'Dent',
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
        university: 'University of Betelgeuse',
      },
    ],
    nationalities: ['British', 'Betelgeusian'],
  },
  cryptographic_holder_binding: true,
} satisfies DcqlW3cVcCredential

describe('dcql-query', () => {
  it('rejects a meta that is an array', () => {
    for (const format of ['mso_mdoc', 'dc+sd-jwt'] as const) {
      expect(() => DcqlQuery.parse({ credentials: [{ id: 'credential', format, meta: [] as never }] })).toThrow(
        expect.objectContaining({
          issues: [expect.objectContaining({ code: 'invalid_type', path: ['credentials', 0, 'meta'] })],
        })
      )
    }
  })

  it('mdoc mvrc query fails with invalid mdoc', (_t) => {
    const query = DcqlQuery.parse(mdocMvrcQuery)
    DcqlQuery.validate(query)

    const credentials = [exampleMdoc]
    const res = DcqlQuery.query(query, credentials)

    assert(!res.can_be_satisfied)
    assert.deepStrictEqual(res.credential_matches, {
      my_credential: {
        success: false,
        credential_query_id: 'my_credential',
        failed_credentials: [
          {
            success: false,
            input_credential_index: 0,
            trusted_authorities: {
              failed_trusted_authorities: [
                {
                  issues: [
                    {
                      severity: 'error',
                      code: 'trusted_authority_mismatch',
                      path: ['authority', 'values'],
                      message:
                        "Expected one of the trusted authority values to be 'one' | 'two' but received 'something'",
                      context: {
                        actual: { type: 'aki', values: ['something'] },
                        expected: { type: 'aki', values: ['one', 'two'] },
                      },
                    },
                  ],
                  success: false,
                  trusted_authority_index: 0,
                },
                {
                  issues: [
                    {
                      severity: 'error',
                      code: 'trusted_authority_mismatch',
                      path: ['authority', 'type'],
                      message: "Expected trusted authority type to be 'openid_federation' but received 'aki'",
                      context: {
                        actual: { type: 'aki', values: ['something'] },
                        expected: {
                          type: 'openid_federation',
                          values: ['https://federation.com', 'https://agent.com'],
                        },
                      },
                    },
                  ],
                  success: false,
                  trusted_authority_index: 1,
                },
              ],
              success: false,
            },
            meta: {
              success: false,
              issues: [
                {
                  severity: 'error',
                  code: 'doctype_mismatch',
                  path: ['doctype'],
                  message: "Expected doctype to be 'org.iso.7367.1.mVRC' but received 'example_doctype'",
                  context: { actual: 'example_doctype', expected: 'org.iso.7367.1.mVRC' },
                },
              ],
            },
            claims: {
              success: false,
              failed_claim_sets: [
                {
                  claim_set_index: undefined,
                  success: false,
                  failed_claim_indexes: [0, 1],
                  valid_claim_indexes: undefined,
                  issues: [
                    {
                      severity: 'error',
                      code: 'claims_path_not_found',
                      path: ['namespaces', 'org.iso.7367.1'],
                      message: "Expected claim 'org.iso.7367.1'.'vehicle_holder' to be defined",
                    },
                    {
                      severity: 'error',
                      code: 'claims_path_not_found',
                      path: ['namespaces', 'org.iso.18013.5.1'],
                      message: "Expected claim 'org.iso.18013.5.1'.'first_name' to be defined",
                    },
                  ],
                },
              ],
              failed_claims: [
                {
                  success: false,
                  claim_id: undefined,
                  issues: [
                    {
                      severity: 'error',
                      code: 'claims_path_not_found',
                      path: ['namespaces', 'org.iso.7367.1'],
                      message: "Expected claim 'org.iso.7367.1'.'vehicle_holder' to be defined",
                    },
                  ],
                  claim_index: 0,
                },
                {
                  success: false,
                  claim_id: undefined,
                  issues: [
                    {
                      severity: 'error',
                      code: 'claims_path_not_found',
                      path: ['namespaces', 'org.iso.18013.5.1'],
                      message: "Expected claim 'org.iso.18013.5.1'.'first_name' to be defined",
                    },
                  ],
                  claim_index: 1,
                },
              ],
              valid_claims: undefined,
            },
          },
        ],
        valid_credentials: undefined,
      },
    })
  })

  it('mdoc mvrc example with multiple credentials succeeds', (_t) => {
    const query = DcqlQuery.parse(mdocMvrcQuery)
    DcqlQuery.validate(query)

    const res = DcqlQuery.query(query, [exampleMdoc, mdocMvrc])

    assert(res.can_be_satisfied)
    assert.deepStrictEqual(res.credential_matches, {
      my_credential: {
        success: true,
        credential_query_id: 'my_credential',
        failed_credentials: res.credential_matches.my_credential.failed_credentials,
        valid_credentials: [
          {
            claims: {
              failed_claim_sets: undefined,
              failed_claims: undefined,
              success: true,
              valid_claim_sets: [
                {
                  claim_set_index: undefined,
                  output: {
                    'org.iso.18013.5.1': {
                      first_name: 'Martin Auer',
                    },
                    'org.iso.7367.1': {
                      vehicle_holder: 'Martin Auer',
                    },
                  },
                  success: true,
                  valid_claim_indexes: [0, 1],
                },
              ],
              valid_claims: [
                {
                  claim_id: undefined,
                  claim_index: 0,
                  output: {
                    'org.iso.7367.1': {
                      vehicle_holder: 'Martin Auer',
                    },
                  },
                  success: true,
                },
                {
                  claim_id: undefined,
                  claim_index: 1,
                  output: {
                    'org.iso.18013.5.1': {
                      first_name: 'Martin Auer',
                    },
                  },
                  success: true,
                },
              ],
            },
            input_credential_index: 1,
            meta: {
              output: {
                credential_format: 'mso_mdoc',
                doctype: 'org.iso.7367.1.mVRC',
                cryptographic_holder_binding: true,
              },
              success: true,
            },
            success: true,
            trusted_authorities: {
              failed_trusted_authorities: undefined,
              success: true,
              valid_trusted_authority: {
                output: {
                  type: 'aki',
                  value: 'one',
                },
                success: true,
                trusted_authority_index: 0,
              },
            },
          },
        ],
      },
    } as const)

    const validCredential = res.credential_matches.my_credential.valid_credentials[0]
    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(
      {
        my_credential: [
          {
            ...validCredential.meta.output,
            authority: {
              ...validCredential.trusted_authorities.valid_trusted_authority?.output,
              values: [validCredential.trusted_authorities.valid_trusted_authority?.output.value],
            },
            namespaces: validCredential.claims.valid_claim_sets[0].output,
          },
        ],
      },
      { dcqlQuery: query }
    )

    assert(presentationQueryResult.can_be_satisfied)
    assert.deepStrictEqual(presentationQueryResult.credential_matches, {
      my_credential: {
        success: true,
        credential_query_id: 'my_credential',
        failed_credentials: undefined,
        valid_credentials: [
          {
            success: true,
            input_credential_index: 0,
            trusted_authorities: {
              success: true,
              valid_trusted_authority: {
                success: true,
                trusted_authority_index: 0,
                output: {
                  type: 'aki',
                  value: 'one',
                },
              },
              failed_trusted_authorities: undefined,
            },
            meta: {
              success: true,
              output: {
                credential_format: 'mso_mdoc',
                doctype: 'org.iso.7367.1.mVRC',
                cryptographic_holder_binding: true,
              },
            },
            claims: {
              success: true,
              failed_claim_sets: undefined,
              valid_claim_sets: [
                {
                  success: true,
                  claim_set_index: undefined,
                  output: {
                    'org.iso.7367.1': {
                      vehicle_holder: 'Martin Auer',
                    },
                    'org.iso.18013.5.1': {
                      first_name: 'Martin Auer',
                    },
                  },
                  valid_claim_indexes: [0, 1],
                },
              ],
              valid_claims: [
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 0,
                  output: {
                    'org.iso.7367.1': {
                      vehicle_holder: 'Martin Auer',
                    },
                  },
                },
                {
                  success: true,
                  claim_index: 1,
                  claim_id: undefined,
                  output: {
                    'org.iso.18013.5.1': {
                      first_name: 'Martin Auer',
                    },
                  },
                },
              ],
              failed_claims: undefined,
            },
          },
        ],
      },
    })
  })

  it('w3cLdpVc example succeeds', (_t) => {
    const query = DcqlQuery.parse(w3cLdpVcQuery)
    DcqlQuery.validate(query)

    const credentials = [exampleW3cLdpVc]
    const res = DcqlQuery.query(query, credentials)

    assert(res.can_be_satisfied)
    assert.deepStrictEqual(res.credential_matches, {
      my_credential: {
        success: true,
        credential_query_id: 'my_credential',
        failed_credentials: undefined,
        valid_credentials: [
          {
            success: true,
            input_credential_index: 0,
            trusted_authorities: {
              success: true,
            },
            meta: {
              success: true,
              output: {
                credential_format: 'ldp_vc',
                cryptographic_holder_binding: false,
                type: [
                  'https://www.w3.org/2018/credentials#VerifiableCredential',
                  'https://example.org/examples#AlumniCredential',
                  'https://example.org/examples#BachelorDegree',
                ],
              },
            },
            claims: {
              success: true,
              failed_claim_sets: undefined,
              valid_claim_sets: [
                {
                  success: true,
                  claim_set_index: undefined,
                  output: {
                    last_name: 'Dent',
                    first_name: 'Arthur',
                    address: {
                      street_address: '42 Market Street',
                    },
                  },
                  valid_claim_indexes: [0, 1, 2],
                },
              ],
              valid_claims: [
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 0,
                  output: {
                    last_name: 'Dent',
                  },
                },
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 1,
                  output: {
                    first_name: 'Arthur',
                  },
                },
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 2,
                  output: {
                    address: {
                      street_address: '42 Market Street',
                    },
                  },
                },
              ],
              failed_claims: undefined,
            },
          },
        ],
      },
    })
  })

  it('w3cLdpVc query fails with invalid type values', (_t) => {
    const query = DcqlQuery.parse(w3cLdpVcQuery)
    DcqlQuery.validate(query)

    const credentials = [
      {
        ...exampleW3cLdpVc,
        // Override type
        type: [
          'https://www.w3.org/2018/credentials#VerifiableCredential',
          'https://example.org/examples#AlumniCredential',
        ],
      },
    ]
    const res = DcqlQuery.query(query, credentials)

    assert(!res.can_be_satisfied)
    expect(res.credential_matches).toStrictEqual({
      my_credential: {
        success: false,
        credential_query_id: 'my_credential',
        valid_credentials: undefined,
        failed_credentials: [
          {
            success: false,
            input_credential_index: 0,
            trusted_authorities: {
              success: true,
            },
            meta: {
              success: false,
              issues: [
                {
                  severity: 'error',
                  code: 'type_mismatch',
                  path: ['type'],
                  message:
                    'Expected type to include all values from one of the following subsets: [https://example.org/examples#AlumniCredential, https://example.org/examples#BachelorDegree] | [https://www.w3.org/2018/credentials#VerifiableCredential, https://example.org/examples#UniversityDegreeCredential]',
                  context: {
                    actual: [
                      'https://www.w3.org/2018/credentials#VerifiableCredential',
                      'https://example.org/examples#AlumniCredential',
                    ],
                    expected: [
                      ['https://example.org/examples#AlumniCredential', 'https://example.org/examples#BachelorDegree'],
                      [
                        'https://www.w3.org/2018/credentials#VerifiableCredential',
                        'https://example.org/examples#UniversityDegreeCredential',
                      ],
                    ],
                  },
                },
              ],
            },
            claims: {
              success: true,
              failed_claim_sets: undefined,
              valid_claim_sets: [
                {
                  success: true,
                  claim_set_index: undefined,
                  output: {
                    last_name: 'Dent',
                    first_name: 'Arthur',
                    address: {
                      street_address: '42 Market Street',
                    },
                  },
                  valid_claim_indexes: [0, 1, 2],
                },
              ],
              valid_claims: [
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 0,
                  output: {
                    last_name: 'Dent',
                  },
                },
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 1,
                  output: {
                    first_name: 'Arthur',
                  },
                },
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 2,
                  output: {
                    address: {
                      street_address: '42 Market Street',
                    },
                  },
                },
              ],
              failed_claims: undefined,
            },
          },
        ],
      },
    })
  })

  it('mdocMvrc example using namespaces succeeds', (_t) => {
    const query = DcqlQuery.parse(mdocNamespaceMvrcQuery)
    DcqlQuery.validate(query)

    const credentials = [mdocMvrc]
    const res = DcqlQuery.query(query, credentials)

    assert(res.can_be_satisfied)
    expect(res.credential_matches.my_credential.valid_credentials?.length).toEqual(1)
  })

  it('sdJwtDc example with multiple credentials succeeds', (_t) => {
    const query = DcqlQuery.parse(sdJwtDcExampleQuery)
    DcqlQuery.validate(query)

    const res = DcqlQuery.query(query, [exampleMdoc, exampleSdJwtDc])

    assert(res.can_be_satisfied)
    expect(res.credential_matches.my_credential.valid_credentials?.length).toEqual(1)
    expect(res.credential_matches.my_credential.failed_credentials?.length).toEqual(1)
  })

  it("sdJwtDc with 'multiple' set to true succeeds", (_t) => {
    const query = DcqlQuery.parse(sdJwtDcMultipleExampleQuery)
    DcqlQuery.validate(query)

    // We add the same credential twice
    const res = DcqlQuery.query(query, [exampleSdJwtDc, exampleSdJwtDc])

    assert(res.can_be_satisfied)

    const match = {
      success: true,
      input_credential_index: 0,
      trusted_authorities: {
        success: true,
      },
      meta: {
        success: true,
        output: {
          credential_format: 'dc+sd-jwt',
          cryptographic_holder_binding: false,
          vct: 'https://credentials.example.com/identity_credential',
        },
      },
      claims: {
        success: true,
        failed_claim_sets: undefined,
        valid_claim_sets: [
          {
            success: true,
            claim_set_index: undefined,
            output: {
              last_name: 'Dent',
              first_name: 'Arthur',
              address: {
                street_address: '42 Market Street',
              },
            },
            valid_claim_indexes: [0, 1, 2],
          },
        ],
        valid_claims: [
          {
            success: true,
            claim_id: undefined,
            claim_index: 0,
            output: {
              last_name: 'Dent',
            },
          },
          {
            success: true,
            claim_id: undefined,
            claim_index: 1,
            output: {
              first_name: 'Arthur',
            },
          },
          {
            success: true,
            claim_id: undefined,
            claim_index: 2,
            output: {
              address: {
                street_address: '42 Market Street',
              },
            },
          },
        ],
        failed_claims: undefined,
      },
    } as const
    assert.deepStrictEqual(res.credential_matches, {
      my_credential: {
        success: true,
        credential_query_id: 'my_credential',
        failed_credentials: undefined,

        // Match should be same except for credential index
        valid_credentials: [match, { ...match, input_credential_index: 1 }],
      },
    } as const)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(
      {
        my_credential: [exampleSdJwtDc, exampleSdJwtDc],
      },
      { dcqlQuery: query }
    )

    expect(presentationQueryResult.can_be_satisfied).toBe(true)
    expect(presentationQueryResult.credential_matches.my_credential.valid_credentials?.length).toEqual(2)
  })

  it("sdJwtDc with 'multiple' set to true but only one credential in the presentation matches", (_t) => {
    const query = DcqlQuery.parse(sdJwtDcMultipleExampleQuery)
    DcqlQuery.validate(query)

    // We add the same credential twice
    const res = DcqlQuery.query(query, [exampleSdJwtDc, exampleSdJwtDc])

    assert(res.can_be_satisfied)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(
      {
        my_credential: [exampleSdJwtDc, exampleMdoc],
      },
      { dcqlQuery: query }
    )
    expect(presentationQueryResult.can_be_satisfied).toBe(false)
  })

  it('sdJwtVc example succeeds', (_t) => {
    const query = DcqlQuery.parse(sdJwtVcQuery)
    DcqlQuery.validate(query)

    const credentials = [exampleSdJwtVc]
    const res = DcqlQuery.query(query, credentials)

    assert(res.can_be_satisfied)
    assert.deepStrictEqual(res.credential_matches, {
      my_credential: {
        success: true,
        credential_query_id: 'my_credential',
        failed_credentials: undefined,
        valid_credentials: [
          {
            success: true,
            input_credential_index: 0,
            trusted_authorities: {
              success: true,
            },
            meta: {
              success: true,
              output: {
                credential_format: 'vc+sd-jwt',
                cryptographic_holder_binding: true,
                type: [
                  'https://www.w3.org/ns/credentials/v2',
                  'https://example.org/examples#AlumniCredential',
                  'https://example.org/examples#BachelorDegree',
                ],
              },
            },
            claims: {
              success: true,
              failed_claim_sets: undefined,
              valid_claim_sets: [
                {
                  success: true,
                  claim_set_index: undefined,
                  output: {
                    last_name: 'Dent',
                    first_name: 'Arthur',
                    address: {
                      street_address: '42 Market Street',
                    },
                  },
                  valid_claim_indexes: [0, 1, 2],
                },
              ],
              valid_claims: [
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 0,
                  output: {
                    last_name: 'Dent',
                  },
                },
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 1,
                  output: {
                    first_name: 'Arthur',
                  },
                },
                {
                  success: true,
                  claim_id: undefined,
                  claim_index: 2,
                  output: {
                    address: {
                      street_address: '42 Market Street',
                    },
                  },
                },
              ],
              failed_claims: undefined,
            },
          },
        ],
      },
    })
  })

  it('sdJwtVc (legacy) example with multiple credentials succeeds', (_t) => {
    const query = DcqlQuery.parse(legacySdJwtVcExampleQuery)
    DcqlQuery.validate(query)

    const res = DcqlQuery.query(query, [exampleMdoc, exampleLegacySdJwtVc])

    assert(res.can_be_satisfied)
    expect(res.credential_matches.my_credential.valid_credentials?.length).toEqual(1)
    expect(res.credential_matches.my_credential.failed_credentials?.length).toEqual(1)
  })

  it("sdJwtVc (legacy) with 'multiple' set to true succeeds", (_t) => {
    const query = DcqlQuery.parse(legacySdJwtDcMultipleExampleQuery)
    DcqlQuery.validate(query)

    // We add the same credential twice
    const res = DcqlQuery.query(query, [exampleLegacySdJwtVc, exampleLegacySdJwtVc])

    assert(res.can_be_satisfied)

    const match = {
      success: true,
      input_credential_index: 0,
      trusted_authorities: {
        success: true,
      },
      meta: {
        success: true,
        output: {
          credential_format: 'vc+sd-jwt',
          cryptographic_holder_binding: false,
          vct: 'https://credentials.example.com/identity_credential',
        },
      },
      claims: {
        success: true,
        failed_claim_sets: undefined,
        valid_claim_sets: [
          {
            success: true,
            claim_set_index: undefined,
            output: {
              last_name: 'Dent',
              first_name: 'Arthur',
              address: {
                street_address: '42 Market Street',
              },
            },
            valid_claim_indexes: [0, 1, 2],
          },
        ],
        valid_claims: [
          {
            success: true,
            claim_id: undefined,
            claim_index: 0,
            output: {
              last_name: 'Dent',
            },
          },
          {
            success: true,
            claim_id: undefined,
            claim_index: 1,
            output: {
              first_name: 'Arthur',
            },
          },
          {
            success: true,
            claim_id: undefined,
            claim_index: 2,
            output: {
              address: {
                street_address: '42 Market Street',
              },
            },
          },
        ],
        failed_claims: undefined,
      },
    } as const
    assert.deepStrictEqual(res.credential_matches, {
      my_credential: {
        success: true,
        credential_query_id: 'my_credential',
        failed_credentials: undefined,

        // Match should be same except for credential index
        valid_credentials: [match, { ...match, input_credential_index: 1 }],
      },
    } as const)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(
      {
        my_credential: [exampleLegacySdJwtVc, exampleLegacySdJwtVc],
      },
      { dcqlQuery: query }
    )

    expect(presentationQueryResult.can_be_satisfied).toBe(true)
    expect(presentationQueryResult.credential_matches.my_credential.valid_credentials?.length).toEqual(2)
  })

  it("sdJwtVc (legacy) with 'multiple' set to true but only one credential in the presentation matches", (_t) => {
    const query = DcqlQuery.parse(legacySdJwtDcMultipleExampleQuery)
    DcqlQuery.validate(query)

    // We add the same credential twice
    const res = DcqlQuery.query(query, [exampleLegacySdJwtVc, exampleLegacySdJwtVc])

    assert(res.can_be_satisfied)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(
      {
        my_credential: [exampleLegacySdJwtVc, exampleMdoc],
      },
      { dcqlQuery: query }
    )
    expect(presentationQueryResult.can_be_satisfied).toBe(false)
  })

  it('throws a DcqlValidationError with the issues of an invalid query', (_t) => {
    const parse = () =>
      DcqlQuery.parse({
        credentials: [
          {
            id: 'my credential',
            format: 'dc+sd-jwt',
            claims: [{ path: ['nationalities', -1] }],
            trusted_authorities: [{ type: 'aki', values: ['a+b'] }],
          },
          { format: 'mso_mdoc', claims: [{ path: ['org.iso.18013.5.1'] }] },
          { id: 'mvrc', format: 'mso_vc', claim_sets: [] },
        ],
      } as never)

    expect(parse).toThrow(DcqlValidationError)
    expect(parse).toThrow(IdentityError)
    expect(parse).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'invalid_format',
            path: ['credentials', 0, 'id'],
            message: 'Expected a non-empty string of alphanumeric, underscore (_) or hyphen (-) characters',
            context: { format: 'regex' },
          },
          {
            severity: 'error',
            code: 'invalid_format',
            path: ['credentials', 0, 'trusted_authorities', 0, 'values', 0],
            message: 'aki trusted authority value must be base64url',
            context: { format: 'regex' },
          },
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['credentials', 0, 'claims', 0, 'path', 1],
            message: 'Expected a string, a non-negative integer or null',
            context: { expected: 'a string, a non-negative integer or null' },
          },
          {
            severity: 'error',
            code: 'missing_value',
            path: ['credentials', 1, 'id'],
            message: 'expected string, received undefined',
            context: { expected: 'string' },
          },
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['credentials', 1, 'claims', 0, 'path'],
            message: 'Expected an array of two strings, a namespace and a data element identifier',
            context: { expected: 'an array of two strings, a namespace and a data element identifier' },
          },
          {
            severity: 'error',
            code: 'empty_array',
            path: ['credentials', 2, 'claim_sets'],
            message: 'Array must be non-empty and have length of at least 1',
          },
        ],
      })
    )
  })

  it('reports an empty array that must not be empty', (_t) => {
    expect(() => DcqlQuery.parse({ credentials: [{ id: 'pid', format: 'dc+sd-jwt', claims: [] as never }] })).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'empty_array',
            path: ['credentials', 0, 'claims'],
            message: 'Array must be non-empty and have length of at least 1',
          },
        ],
      })
    )
  })

  it('reports duplicate and unknown ids with their location', (_t) => {
    const parse = () =>
      DcqlQuery.parse({
        credentials: [
          { id: 'pid', format: 'dc+sd-jwt' },
          {
            id: 'mdl',
            format: 'mso_mdoc',
            claims: [{ id: 'given_name', path: ['org.iso.18013.5.1', 'given_name'] }],
            claim_sets: [['given_name'], ['given_name', 'family_name']],
          },
          { id: 'pid', format: 'dc+sd-jwt' },
        ],
        credential_sets: [{ options: [['pid'], ['mdl', 'photo_id']] }],
      })

    expect(parse).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'unknown_claim_id',
            path: ['credentials', 1, 'claim_sets', 1, 1],
            message: "Claim set 1 refers to the claim id 'family_name', which is not in 'claims'",
          },
          {
            severity: 'error',
            code: 'duplicate_credential_query_id',
            path: ['credentials', 2, 'id'],
            message: "The credential query id 'pid' is present more than once",
          },
          {
            severity: 'error',
            code: 'unknown_credential_query_id',
            path: ['credential_sets', 0, 'options', 1, 1],
            message: "Credential set 0 refers to the credential query id 'photo_id', which is not in 'credentials'",
          },
        ],
      })
    )
  })

  it('validate reports the issues of a query that was not parsed', (_t) => {
    expect(() =>
      DcqlQuery.validate({
        credentials: [
          { id: 'pid', format: 'dc+sd-jwt', multiple: false, require_cryptographic_holder_binding: true },
          { id: 'pid', format: 'dc+sd-jwt', multiple: false, require_cryptographic_holder_binding: true },
        ],
      })
    ).toThrow(
      expect.objectContaining({
        issues: [expect.objectContaining({ code: 'duplicate_credential_query_id', path: ['credentials', 1, 'id'] })],
      })
    )
  })

  it('reports duplicate claim ids, and claims without id when there are claim sets', (_t) => {
    const parse = () =>
      DcqlQuery.parse({
        credentials: [
          {
            id: 'pid',
            format: 'dc+sd-jwt',
            claims: [
              { id: 'name', path: ['given_name'] },
              { id: 'name', path: ['family_name'] },
              { path: ['birthdate'] },
            ],
            claim_sets: [['name']],
          },
        ],
      })

    expect(parse).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'duplicate_claim_id',
            path: ['credentials', 0, 'claims', 1, 'id'],
            message: "The claim id 'name' is present more than once in claims",
          },
          {
            severity: 'error',
            code: 'missing_value',
            path: ['credentials', 0, 'claims', 2, 'id'],
            message: 'A claim needs an id when the credential query has claim_sets',
            context: { expected: 'string' },
          },
        ],
      })
    )

    // Without claim sets, a claim id is optional
    expect(() =>
      DcqlQuery.parse({ credentials: [{ id: 'pid', format: 'dc+sd-jwt', claims: [{ path: ['birthdate'] }] }] })
    ).not.toThrow()
  })

  it('rejects an empty vct_values, which OpenID4VP 1.0 Appendix B.3.5 does not allow', (_t) => {
    expect(() =>
      DcqlQuery.parse({ credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: [] as never } }] })
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'empty_array',
            path: ['credentials', 0, 'meta', 'vct_values'],
            message: 'Array must be non-empty and have length of at least 1',
          },
        ],
      })
    )
  })

  it('matches vct_values with the vct or one of the aka_vcts of an SD-JWT VC, SD-JWT VC draft -28 Section 2.2.2.2', (_t) => {
    const query = DcqlQuery.parse({
      credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['https://example.com/pid'] } }],
    })
    const pid = {
      credential_format: 'dc+sd-jwt',
      vct: 'https://example.com/national-pid',
      claims: {},
      cryptographic_holder_binding: true,
    } satisfies DcqlSdJwtVcCredential
    const metaResult = (credential: DcqlSdJwtVcCredential) => {
      const match = DcqlQuery.query(query, [credential]).credential_matches.pid
      return (match.valid_credentials ?? match.failed_credentials)?.[0].meta
    }

    assert.deepStrictEqual(metaResult({ ...pid, vct: 'https://example.com/pid' }), {
      success: true,
      output: { credential_format: 'dc+sd-jwt', cryptographic_holder_binding: true, vct: 'https://example.com/pid' },
    })
    assert.deepStrictEqual(metaResult({ ...pid, aka_vcts: ['https://example.com/pid'] }), {
      success: true,
      output: {
        credential_format: 'dc+sd-jwt',
        cryptographic_holder_binding: true,
        vct: 'https://example.com/national-pid',
        aka_vcts: ['https://example.com/pid'],
      },
    })
    assert.deepStrictEqual(metaResult({ ...pid, aka_vcts: ['https://example.com/other'] }), {
      success: false,
      issues: [
        {
          severity: 'error',
          code: 'vct_mismatch',
          path: ['vct'],
          message:
            "Expected vct or one of aka_vcts to be 'https://example.com/pid' but received 'https://example.com/national-pid', 'https://example.com/other'",
          context: {
            expected: ['https://example.com/pid'],
            actual: 'https://example.com/national-pid',
            aka_vcts: ['https://example.com/other'],
          },
        },
      ],
    })
    assert.deepStrictEqual(metaResult(pid), {
      success: false,
      issues: [
        {
          severity: 'error',
          code: 'vct_mismatch',
          path: ['vct'],
          message: "Expected vct to be 'https://example.com/pid' but received 'https://example.com/national-pid'",
          context: { expected: ['https://example.com/pid'], actual: 'https://example.com/national-pid' },
        },
      ],
    })
    const escapedMetaResult = metaResult({ ...pid, aka_vcts: [`https://example.com/other\n${'a'.repeat(300)}`] })
    assert(escapedMetaResult?.success === false)
    assert.strictEqual(
      escapedMetaResult.issues[0].message,
      `Expected vct or one of aka_vcts to be 'https://example.com/pid' but received 'https://example.com/national-pid', 'https://example.com/other\\n${'a'.repeat(174)}...'`
    )
    assert.deepStrictEqual(metaResult({ ...pid, aka_vcts: [''] }), {
      success: false,
      issues: [
        {
          severity: 'error',
          code: 'too_small',
          path: ['aka_vcts', 0],
          message: 'Expected a non-empty string',
          context: { minimum: 1, inclusive: true, origin: 'string' },
        },
      ],
    })

    // The vct_mismatch is also listed next to an aborting issue of another field
    const queryWithoutHolderBinding = DcqlQuery.parse({
      credentials: [
        {
          id: 'pid',
          format: 'dc+sd-jwt',
          require_cryptographic_holder_binding: false,
          meta: { vct_values: ['https://example.com/pid'] },
        },
      ],
    })
    const invalidHolderBinding = { ...pid, cryptographic_holder_binding: 'yes' as unknown as boolean }
    const invalidMeta = DcqlQuery.query(queryWithoutHolderBinding, [invalidHolderBinding]).credential_matches.pid
      .failed_credentials?.[0].meta
    assert(invalidMeta?.success === false)
    assert.deepStrictEqual(
      invalidMeta.issues.map(({ code, path }) => ({ code, path })),
      [
        { code: 'invalid_type', path: ['cryptographic_holder_binding'] },
        { code: 'vct_mismatch', path: ['vct'] },
      ]
    )
  })

  it('escapes the values of the credential in the messages of meta issues', (_t) => {
    const query = DcqlQuery.parse({
      credentials: [{ id: 'mdl', format: 'mso_mdoc', meta: { doctype_value: 'org.iso.18013.5.1.mDL' } }],
    })
    const meta = DcqlQuery.query(query, [
      {
        credential_format: 'mso_mdoc',
        doctype: 'org.iso.18013.5.1.mDL\nforged',
        namespaces: {},
        cryptographic_holder_binding: 'yes\nforged' as unknown as boolean,
      },
    ]).credential_matches.mdl.failed_credentials?.[0].meta
    assert(meta?.success === false)
    assert.deepStrictEqual(
      meta.issues.map(({ message }) => message),
      [
        "Expected cryptographic_holder_binding to be true (because credential query 'mdl' requires cryptographic holder binding), but received yes\\nforged",
        "Expected doctype to be 'org.iso.18013.5.1.mDL' but received 'org.iso.18013.5.1.mDL\\nforged'",
      ]
    )
  })

  it('rejects empty claim values, which OpenID4VP 1.0 Section 6.3 does not allow', (_t) => {
    expect(() =>
      DcqlQuery.parse({
        credentials: [
          { id: 'pid', format: 'dc+sd-jwt', claims: [{ path: ['given_name'], values: [] }] },
          { id: 'mdl', format: 'mso_mdoc', claims: [{ path: ['org.iso.18013.5.1', 'given_name'], values: [] }] },
        ],
      })
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'empty_array',
            path: ['credentials', 0, 'claims', 0, 'values'],
            message: 'Array must be non-empty and have length of at least 1',
          },
          {
            severity: 'error',
            code: 'empty_array',
            path: ['credentials', 1, 'claims', 0, 'values'],
            message: 'Array must be non-empty and have length of at least 1',
          },
        ],
      })
    )

    expect(() =>
      DcqlQuery.parse({
        credentials: [
          { id: 'pid', format: 'dc+sd-jwt', claims: [{ path: ['given_name'] }, { path: ['age'], values: [18] }] },
        ],
      })
    ).not.toThrow()
  })

  it('rejects an empty credential set option, which OpenID4VP 1.0 Section 6.2 does not allow', (_t) => {
    expect(() =>
      DcqlQuery.parse({
        credentials: [{ id: 'pid', format: 'dc+sd-jwt' }],
        credential_sets: [{ options: [['pid'], []] }],
      })
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'empty_array',
            path: ['credential_sets', 0, 'options', 1],
            message: 'Array must be non-empty and have length of at least 1',
          },
        ],
      })
    )

    expect(() =>
      DcqlQuery.parse({ credentials: [{ id: 'pid', format: 'dc+sd-jwt' }], credential_sets: [{ options: [['pid']] }] })
    ).not.toThrow()
  })
})

describe('dcql-query with a format that is not supported', () => {
  const doctype = 'eu.europa.ec.av.1'
  const zkCredentialQuery = {
    id: 'age_credential_zk',
    format: 'mso_mdoc_zk',
    meta: {
      doctype_value: doctype,
      zk_system_type: [{ system: 'longfellow-libzk-v1', num_attributes: 1, version: 6 }],
    },
    claims: [{ path: [doctype, 'age_over_18'], intent_to_retain: false }],
  }
  const mdocCredentialQuery = {
    id: 'age_credential_mdoc',
    format: 'mso_mdoc',
    meta: { doctype_value: doctype },
    claims: [{ path: [doctype, 'age_over_18'] }],
  } satisfies DcqlCredentialQuery.Input
  const ageMdoc = {
    credential_format: 'mso_mdoc',
    doctype,
    namespaces: { [doctype]: { age_over_18: true } },
    cryptographic_holder_binding: true,
  } satisfies DcqlMdocCredential
  const unsupportedIssue = {
    severity: 'error',
    code: 'unsupported',
    path: ['credential_format'],
    message:
      "Format 'mso_mdoc_zk' is not supported, expected one of 'mso_mdoc', 'dc+sd-jwt', 'vc+sd-jwt', 'jwt_vc_json', 'ldp_vc'",
    context: { supported: ['mso_mdoc', 'dc+sd-jwt', 'vc+sd-jwt', 'jwt_vc_json', 'ldp_vc'] },
  }

  const issuesOf = (credentialQuery: unknown) => {
    try {
      DcqlQuery.parse({ credentials: [credentialQuery] } as DcqlQuery.Input)
    } catch (error) {
      assert(error instanceof DcqlValidationError)
      return error.issues.map(({ code, path }) => ({ code, path: path.slice(2) }))
    }
    return []
  }

  it('satisfies a credential set with another option (OpenID4VP 1.0 Section 6.4.2)', () => {
    const query = DcqlQuery.parse({
      credentials: [zkCredentialQuery, mdocCredentialQuery],
      credential_sets: [{ options: [['age_credential_zk'], ['age_credential_mdoc']], purpose: 'Age verification' }],
    })
    const result = DcqlQuery.query(query, [ageMdoc])

    expect(result.can_be_satisfied).toBe(true)
    expect(result.credential_sets?.[0].matching_options).toEqual([['age_credential_mdoc']])
    expect(result.credential_matches.age_credential_mdoc.success).toBe(true)
    expect(result.credential_matches.age_credential_zk.success).toBe(false)
    expect(result.credential_matches.age_credential_zk.failed_credentials?.[0].meta).toEqual({
      success: false,
      issues: [unsupportedIssue],
    })
    expect(DcqlQueryResult.zModel.parse(result)).toEqual(result)
  })

  it('never matches a credential, also not one with the format of the query', () => {
    const query = DcqlQuery.parse({ credentials: [{ id: 'zk', format: 'mso_mdoc_zk' }] })
    const zkCredential = { ...ageMdoc, credential_format: 'mso_mdoc_zk' } as never

    for (const credentials of [[], [ageMdoc], [zkCredential]]) {
      const result = DcqlQuery.query(query, credentials)
      expect(result.can_be_satisfied).toBe(false)
      expect(result.credential_matches.zk.success).toBe(false)
      expect(result.credential_matches.zk.failed_credentials?.map(({ meta }) => meta) ?? []).toEqual(
        credentials.map(() => ({ success: false, issues: [unsupportedIssue] }))
      )
    }
  })

  it('does not satisfy a query that requires it next to a credential that matches', () => {
    const query = DcqlQuery.parse({ credentials: [zkCredentialQuery, mdocCredentialQuery] })
    expect(DcqlQuery.query(query, [ageMdoc]).can_be_satisfied).toBe(false)
  })

  it('keeps the meta and claims, and tells it apart from a supported format', () => {
    const query = DcqlQuery.parse({ credentials: [zkCredentialQuery, mdocCredentialQuery] })

    expect(query.credentials[0]).toEqual({
      ...zkCredentialQuery,
      multiple: false,
      require_cryptographic_holder_binding: true,
    })
    expect(DcqlQuery.parse(query)).toEqual(query)
    expect(query.credentials.map(DcqlCredentialQuery.isSupportedFormat)).toEqual([false, true])
  })

  it('validates the members that do not depend on the format (OpenID4VP 1.0 Sections 6.1 and 6.3)', () => {
    const issues = (members: Record<string, unknown>) => issuesOf({ ...zkCredentialQuery, ...members })

    expect(issues({ id: 'not an id' })).toEqual([{ code: 'invalid_format', path: ['id'] }])
    expect(issues({ multiple: 'true' })).toEqual([{ code: 'invalid_type', path: ['multiple'] }])
    expect(issues({ meta: 'meta' })).toEqual([{ code: 'invalid_type', path: ['meta'] }])
    expect(issues({ claims: [] })).toEqual([{ code: 'empty_array', path: ['claims'] }])
    expect(issues({ claims: [{ id: 'age' }] })).toEqual([{ code: 'missing_value', path: ['claims', 0, 'path'] }])
    expect(issues({ claims: [{ id: 'age', path: ['age'] }], claim_sets: [['name']] })).toEqual([
      { code: 'unknown_claim_id', path: ['claim_sets', 0, 0] },
    ])
    expect(issues({ trusted_authorities: [{ type: 'aki', values: ['a+b'] }] })).toEqual([
      { code: 'invalid_format', path: ['trusted_authorities', 0, 'values', 0] },
    ])
  })

  it('rejects a format that is missing, empty or not a string', () => {
    const { format: _, ...withoutFormat } = zkCredentialQuery

    for (const query of [
      withoutFormat,
      ...[null, 1, ['mso_mdoc'], {}].map((format) => ({ ...withoutFormat, format })),
    ]) {
      expect(issuesOf(query)).toEqual([{ code: 'invalid_value', path: ['format'] }])
    }
    expect(issuesOf({ ...zkCredentialQuery, format: '' })).toEqual([{ code: 'too_small', path: ['format'] }])
  })

  it.each([
    ['mso_mdoc', { claims: [{ path: ['age_over_18'] }] }, ['claims', 0, 'path']],
    ['mso_mdoc', { meta: { doctype_value: 1 } }, ['meta', 'doctype_value']],
    ['dc+sd-jwt', { meta: { vct_values: 'pid' } }, ['meta', 'vct_values']],
    ['vc+sd-jwt', { meta: { type_values: 'pid' } }, ['meta', 'type_values']],
    ['jwt_vc_json', { meta: { type_values: 'pid' } }, ['meta', 'type_values']],
    ['ldp_vc', { meta: { type_values: 'pid' } }, ['meta', 'type_values']],
  ])('does not accept an invalid %s query as one of an unsupported format', (format, members, path) => {
    expect(issuesOf({ id: 'invalid', format, ...members })).toEqual([{ code: 'invalid_type', path }])
  })
})
