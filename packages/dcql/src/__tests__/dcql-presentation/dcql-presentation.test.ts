import { assert, describe, expect, test } from 'vitest'
import { DcqlValidationError } from '../../dcql-error'
import { DcqlPresentation } from '../../dcql-presentation/m-dcql-presentation'
import { DcqlPresentationResult } from '../../dcql-presentation/m-dcql-presentation-result'
import { DcqlQuery } from '../../dcql-query'
import type { DcqlClaimsQuery } from '../../dcql-query/m-dcql-claims-query'
import { type DcqlClaimValue, DcqlNotDisclosed } from '../../u-dcql'
import type { DcqlSdJwtVcCredential } from '../../u-dcql-credential'

describe('DCQL presentation with claim sets', () => {
  test('Correctly handles a presentation with one credential but the query requested two', () => {
    const dcqlQuery: DcqlQuery.Input = {
      credentials: [
        {
          id: 'c5d24076-71b1-4eb8-b3b2-1853a9f7e6b5',
          format: 'vc+sd-jwt',
          claims: [{ path: ['given_name'] }, { path: ['family_name'] }],
          meta: {
            vct_values: ['PersonIdentificationData'],
          },
        },
        {
          id: 'a50b7f9f-b5b1-4845-a7d3-3eb4830fdedc',
          format: 'vc+sd-jwt',
          claims: [{ path: ['expiry_date'] }, { path: ['document_number'] }],
          meta: {
            vct_values: ['MDL'],
          },
        },
      ],
    }

    const dcqlPresentation = {
      'c5d24076-71b1-4eb8-b3b2-1853a9f7e6b5': [
        {
          claims: {
            given_name: { foo: {} },
            family_name: { bar: {} },
          },
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          cryptographic_holder_binding: true,
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(dcqlQuery)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(presentationQueryResult.can_be_satisfied).toEqual(false)
  })

  test('Correctly handles an SD-JWT VC presentation where a specific array index was requested, but presentation should not require the exact index due to possible array reordering with selective disclosure', () => {
    const dcqlQuery: DcqlQuery.Input = {
      credentials: [
        {
          id: 'c5d24076-71b1-4eb8-b3b2-1853a9f7e6b5',
          format: 'vc+sd-jwt',
          claims: [{ path: ['nationalities', 1], values: ['NL'] }],
        },
      ],
    }

    const dcqlPresentation = {
      'c5d24076-71b1-4eb8-b3b2-1853a9f7e6b5': [
        {
          claims: {
            // Only NL disclosed, so it's now at index 0 instead of the requested 1
            nationalities: ['NL'],
          },
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          cryptographic_holder_binding: true,
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(dcqlQuery)
    DcqlQuery.validate(parsedQuery)

    // For credential query it is not allowed, since the array index MUST match exactly
    const credentialQueryResult = DcqlQuery.query(parsedQuery, dcqlPresentation['c5d24076-71b1-4eb8-b3b2-1853a9f7e6b5'])
    assert(!credentialQueryResult.can_be_satisfied)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    // For presentations we allow the array ordering to be different
    assert(presentationQueryResult.can_be_satisfied)
  })

  test('Correctly handles a presentation with multiple claim sets where the first claim set matches', () => {
    const query: DcqlQuery.Input = {
      credentials: [
        {
          id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['PersonIdentificationData'] },
          claims: [
            { id: 'a', path: ['given_name'] },
            { id: 'b', path: ['family_name'] },
            { id: 'c', path: ['tax_id_code'] },
          ],
          claim_sets: [['c'], ['a', 'b']],
        },
      ],
    }

    const dcqlPresentation = {
      '8c791a1f-12b4-41fe-a892-236c2887fa8e': [
        {
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          cryptographic_holder_binding: true,
          claims: {
            tax_id_code: { baz: {} },
          },
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(query)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(presentationQueryResult).toEqual({
      can_be_satisfied: true,
      credential_matches: {
        '8c791a1f-12b4-41fe-a892-236c2887fa8e': {
          success: true,
          credential_query_id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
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
                  vct: 'PersonIdentificationData',
                },
              },
              claims: {
                success: true,
                failed_claim_sets: [
                  {
                    claim_set_index: 1,
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'given_name'],
                        message: "Expected claim 'given_name' to be defined",
                      },
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'family_name'],
                        message: "Expected claim 'family_name' to be defined",
                      },
                    ],
                    failed_claim_indexes: [0, 1],
                    valid_claim_indexes: undefined,
                  },
                ],
                valid_claim_sets: [
                  {
                    claim_set_index: 0,
                    success: true,
                    output: {
                      tax_id_code: {
                        baz: {},
                      },
                    },
                    valid_claim_indexes: [2],
                  },
                ],
                valid_claims: [
                  {
                    success: true,
                    claim_index: 2,
                    claim_id: 'c',
                    output: {
                      tax_id_code: {
                        baz: {},
                      },
                    },
                  },
                ],
                failed_claims: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'given_name'],
                        message: "Expected claim 'given_name' to be defined",
                      },
                    ],
                    claim_index: 0,
                    claim_id: 'a',
                  },
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'family_name'],
                        message: "Expected claim 'family_name' to be defined",
                      },
                    ],
                    claim_index: 1,
                    claim_id: 'b',
                  },
                ],
              },
            },
          ],
        },
      },
      credential_sets: undefined,
    })
  })

  test('Correctly handles a presentation with multiple claim sets where the second claim set matches', () => {
    const query: DcqlQuery.Input = {
      credentials: [
        {
          id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['PersonIdentificationData'] },
          claims: [
            { id: 'a', path: ['given_name'] },
            { id: 'b', path: ['family_name'] },
            { id: 'c', path: ['tax_id_code'] },
          ],
          claim_sets: [['c'], ['a', 'b']],
        },
      ],
    }

    const dcqlPresentation = {
      '8c791a1f-12b4-41fe-a892-236c2887fa8e': [
        {
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          claims: {
            given_name: {
              foo: {},
            },
            family_name: {
              bar: {},
            },
          },
          cryptographic_holder_binding: true,
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(query)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(presentationQueryResult).toEqual({
      can_be_satisfied: true,
      credential_matches: {
        '8c791a1f-12b4-41fe-a892-236c2887fa8e': {
          success: true,
          credential_query_id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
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
                  vct: 'PersonIdentificationData',
                },
              },
              claims: {
                success: true,
                failed_claim_sets: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_set_index: 0,
                    failed_claim_indexes: [2],
                    valid_claim_indexes: undefined,
                  },
                ],
                valid_claim_sets: [
                  {
                    success: true,
                    claim_set_index: 1,
                    output: {
                      given_name: {
                        foo: {},
                      },
                      family_name: {
                        bar: {},
                      },
                    },
                    valid_claim_indexes: [0, 1],
                  },
                ],
                valid_claims: [
                  {
                    success: true,
                    claim_index: 0,
                    claim_id: 'a',
                    output: {
                      given_name: {
                        foo: {},
                      },
                    },
                  },
                  {
                    success: true,
                    claim_index: 1,
                    claim_id: 'b',
                    output: {
                      family_name: {
                        bar: {},
                      },
                    },
                  },
                ],
                failed_claims: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_index: 2,
                    claim_id: 'c',
                  },
                ],
              },
            },
          ],
        },
      },
    })
  })

  test('Correctly handles a presentation with a credential set and multiple claim sets where the first credential set and second claim set matches', () => {
    const query: DcqlQuery.Input = {
      credentials: [
        {
          id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['PersonIdentificationData'] },
          claims: [
            { id: 'a', path: ['given_name'] },
            { id: 'b', path: ['family_name'] },
            { id: 'c', path: ['tax_id_code'] },
          ],
          claim_sets: [['c'], ['a', 'b']],
        },
      ],
      credential_sets: [
        {
          options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
          required: true,
        },
      ],
    }

    const dcqlPresentation = {
      '8c791a1f-12b4-41fe-a892-236c2887fa8e': [
        {
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          cryptographic_holder_binding: true,
          claims: {
            given_name: {
              foo: {},
            },
            family_name: {
              bar: {},
            },
          },
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(query)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(presentationQueryResult).toEqual({
      can_be_satisfied: true,
      credential_sets: [
        {
          options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
          required: true,
          matching_options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
        },
      ],
      credential_matches: {
        '8c791a1f-12b4-41fe-a892-236c2887fa8e': {
          success: true,
          credential_query_id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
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
                  vct: 'PersonIdentificationData',
                  cryptographic_holder_binding: true,
                },
              },
              claims: {
                success: true,
                failed_claim_sets: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_set_index: 0,
                    failed_claim_indexes: [2],
                    valid_claim_indexes: undefined,
                  },
                ],
                valid_claim_sets: [
                  {
                    success: true,
                    claim_set_index: 1,
                    output: {
                      given_name: {
                        foo: {},
                      },
                      family_name: {
                        bar: {},
                      },
                    },
                    valid_claim_indexes: [0, 1],
                  },
                ],
                valid_claims: [
                  {
                    success: true,
                    claim_index: 0,
                    claim_id: 'a',
                    output: {
                      given_name: {
                        foo: {},
                      },
                    },
                  },
                  {
                    success: true,
                    claim_index: 1,
                    claim_id: 'b',
                    output: {
                      family_name: {
                        bar: {},
                      },
                    },
                  },
                ],
                failed_claims: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_index: 2,
                    claim_id: 'c',
                  },
                ],
              },
            },
          ],
        },
      },
    })
  })

  test('Correctly handles a presentation with multiple credential sets where credentials from an optional credential set are missing', () => {
    const query: DcqlQuery.Input = {
      credentials: [
        {
          id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['PersonIdentificationData'] },
          claims: [
            { id: 'a', path: ['given_name'] },
            { id: 'b', path: ['family_name'] },
            { id: 'c', path: ['tax_id_code'] },
          ],
          claim_sets: [['c'], ['a', 'b']],
        },
        {
          id: 'a46e92c0-847f-41f2-9218-2914e1d2388a',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['SomeRandomVct'] },
          claims: [{ id: 'a', path: ['given_name'] }],
        },
      ],
      credential_sets: [
        {
          options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
          required: true,
        },
        {
          options: [['a46e92c0-847f-41f2-9218-2914e1d2388a']],
          required: false,
        },
      ],
    }

    const dcqlPresentation = {
      '8c791a1f-12b4-41fe-a892-236c2887fa8e': [
        {
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          claims: {
            given_name: { foo: {} },
            family_name: { bar: {} },
          },
          cryptographic_holder_binding: true,
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(query)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(presentationQueryResult).toEqual({
      can_be_satisfied: true,
      credential_sets: [
        {
          options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
          required: true,
          matching_options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
        },
        {
          options: [['a46e92c0-847f-41f2-9218-2914e1d2388a']],
          required: false,
        },
      ],
      credential_matches: {
        '8c791a1f-12b4-41fe-a892-236c2887fa8e': {
          success: true,
          credential_query_id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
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
                  vct: 'PersonIdentificationData',
                },
              },
              claims: {
                success: true,
                failed_claim_sets: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_set_index: 0,
                    failed_claim_indexes: [2],
                    valid_claim_indexes: undefined,
                  },
                ],
                valid_claim_sets: [
                  {
                    success: true,
                    claim_set_index: 1,
                    output: {
                      given_name: {
                        foo: {},
                      },
                      family_name: {
                        bar: {},
                      },
                    },
                    valid_claim_indexes: [0, 1],
                  },
                ],
                valid_claims: [
                  {
                    success: true,
                    claim_index: 0,
                    claim_id: 'a',
                    output: {
                      given_name: {
                        foo: {},
                      },
                    },
                  },
                  {
                    success: true,
                    claim_index: 1,
                    claim_id: 'b',
                    output: {
                      family_name: {
                        bar: {},
                      },
                    },
                  },
                ],
                failed_claims: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_index: 2,
                    claim_id: 'c',
                  },
                ],
              },
            },
          ],
        },
      },
    })
  })

  test('Correctly handles a presentation with multiple credential sets where credentials from an optional credential set are provided but do not match the query', () => {
    const query: DcqlQuery.Input = {
      credentials: [
        {
          id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['PersonIdentificationData'] },
          claims: [
            { id: 'a', path: ['given_name'] },
            { id: 'b', path: ['family_name'] },
            { id: 'c', path: ['tax_id_code'] },
          ],
          claim_sets: [['c'], ['a', 'b']],
        },
        {
          id: 'a46e92c0-847f-41f2-9218-2914e1d2388a',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['SomeRandomVct'] },
          claims: [{ id: 'a', path: ['given_name'] }],
        },
      ],
      credential_sets: [
        {
          options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
          required: true,
        },
        {
          options: [['a46e92c0-847f-41f2-9218-2914e1d2388a']],
          required: false,
        },
      ],
    }

    const dcqlPresentation = {
      '8c791a1f-12b4-41fe-a892-236c2887fa8e': [
        {
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          cryptographic_holder_binding: true,
          claims: {
            given_name: { foo: {} },
            family_name: { bar: {} },
          },
        },
      ],
      'a46e92c0-847f-41f2-9218-2914e1d2388a': [
        {
          credential_format: 'vc+sd-jwt' as const,
          vct: 'PersonIdentificationData',
          cryptographic_holder_binding: true,
          claims: {
            given_name: { foo: {} },
            family_name: { bar: {} },
          },
        },
      ],
    }

    const parsedQuery = DcqlQuery.parse(query)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(presentationQueryResult).toEqual({
      can_be_satisfied: false,
      credential_sets: [
        {
          options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
          required: true,
          matching_options: [['8c791a1f-12b4-41fe-a892-236c2887fa8e']],
        },
        {
          matching_options: undefined,
          options: [['a46e92c0-847f-41f2-9218-2914e1d2388a']],
          required: false,
        },
      ],
      credential_matches: {
        '8c791a1f-12b4-41fe-a892-236c2887fa8e': {
          success: true,
          credential_query_id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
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
                  vct: 'PersonIdentificationData',
                },
              },
              claims: {
                success: true,
                failed_claim_sets: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_set_index: 0,
                    failed_claim_indexes: [2],
                    valid_claim_indexes: undefined,
                  },
                ],
                valid_claim_sets: [
                  {
                    success: true,
                    claim_set_index: 1,
                    output: {
                      given_name: {
                        foo: {},
                      },
                      family_name: {
                        bar: {},
                      },
                    },
                    valid_claim_indexes: [0, 1],
                  },
                ],
                valid_claims: [
                  {
                    success: true,
                    claim_index: 0,
                    claim_id: 'a',
                    output: {
                      given_name: {
                        foo: {},
                      },
                    },
                  },
                  {
                    success: true,
                    claim_index: 1,
                    claim_id: 'b',
                    output: {
                      family_name: {
                        bar: {},
                      },
                    },
                  },
                ],
                failed_claims: [
                  {
                    success: false,
                    issues: [
                      {
                        severity: 'error',
                        code: 'claims_path_not_found',
                        path: ['claims', 'tax_id_code'],
                        message: "Expected claim 'tax_id_code' to be defined",
                      },
                    ],
                    claim_index: 2,
                    claim_id: 'c',
                  },
                ],
              },
            },
          ],
        },
        'a46e92c0-847f-41f2-9218-2914e1d2388a': {
          success: false,
          credential_query_id: 'a46e92c0-847f-41f2-9218-2914e1d2388a',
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
                    code: 'vct_mismatch',
                    path: ['vct'],
                    message: "Expected vct to be 'SomeRandomVct' but received 'PersonIdentificationData'",
                    context: { actual: 'PersonIdentificationData', expected: ['SomeRandomVct'] },
                  },
                ],
              },
              claims: {
                success: true,
                failed_claim_sets: undefined,
                valid_claim_sets: [
                  {
                    success: true,
                    output: {
                      given_name: {
                        foo: {},
                      },
                    },
                    valid_claim_indexes: [0],
                  },
                ],
                valid_claims: [
                  {
                    success: true,
                    claim_index: 0,
                    claim_id: 'a',
                    output: {
                      given_name: {
                        foo: {},
                      },
                    },
                  },
                ],
                failed_claims: undefined,
              },
            },
          ],
        },
      },
    })
  })

  test('Correctly handles a presentation without cryptographic binding but required in query', () => {
    const query: DcqlQuery.Input = {
      credentials: [
        {
          id: '8c791a1f-12b4-41fe-a892-236c2887fa8e',
          format: 'vc+sd-jwt',
          meta: { vct_values: ['PersonIdentificationData'] },
          claims: [{ path: ['given_name'] }],
        },
        {
          id: '5ff30b81-fd6b-4133-97c9-0c4520789e84',
          format: 'mso_mdoc',
          meta: { doctype_value: 'PersonIdentificationData' },
          claims: [{ path: ['namespace', 'given_name'] }],
          require_cryptographic_holder_binding: true,
        },
      ],
    }

    const dcqlPresentation = {
      '8c791a1f-12b4-41fe-a892-236c2887fa8e': {
        credential_format: 'vc+sd-jwt',
        vct: 'PersonIdentificationData',
        cryptographic_holder_binding: false,
        claims: {
          given_name: { foo: {} },
          family_name: { bar: {} },
        },
      },
      '5ff30b81-fd6b-4133-97c9-0c4520789e84': {
        credential_format: 'mso_mdoc',
        doctype: 'PersonIdentificationData',
        cryptographic_holder_binding: false,
        namespaces: {
          namespace: {
            given_name: 'foo',
            family_name: 'bar',
          },
        },
      },
    } as const

    const parsedQuery = DcqlQuery.parse(query)
    DcqlQuery.validate(parsedQuery)

    const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(dcqlPresentation, {
      dcqlQuery: parsedQuery,
    })

    expect(
      presentationQueryResult.credential_matches['8c791a1f-12b4-41fe-a892-236c2887fa8e'].failed_credentials?.[0].meta
    ).toEqual({
      issues: [
        {
          severity: 'error',
          code: 'cryptographic_holder_binding_required',
          path: ['cryptographic_holder_binding'],
          message:
            "Expected cryptographic_holder_binding to be true (because credential query '8c791a1f-12b4-41fe-a892-236c2887fa8e' requires cryptographic holder binding), but received false",
        },
      ],
      success: false,
    })
  })
})

describe('DCQL presentation without a DCQL query', () => {
  test('parse only checks the structure of the vp_token', () => {
    // Without the query there are no credential query ids or 'multiple' to check the keys against
    expect(DcqlPresentation.parse({ unknown: ['presentation-1', 'presentation-2'] })).toEqual({
      unknown: ['presentation-1', 'presentation-2'],
    })
    expect(() => DcqlPresentation.parse({ pid: [] })).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'empty_array',
            path: ['pid'],
            message: 'Array must be non-empty and have length of at least 1',
          },
        ],
      })
    )
  })
})

// OpenID4VP 1.0 Sections 6.4.2 and 8.1: the rules for a vp_token that need no verification of its presentations
describe('DCQL presentation with a DCQL query', () => {
  const dcqlQuery = DcqlQuery.parse({
    credentials: [
      { id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['https://example.com/pid'] } },
      { id: 'mdl', format: 'mso_mdoc', meta: { doctype_value: 'org.iso.18013.5.1.mDL' }, multiple: true },
    ],
  })

  test('parse accepts one presentation for a credential query, and more for one with multiple', () => {
    const presentation = { pid: ['pid-presentation'], mdl: ['mdl-presentation-1', 'mdl-presentation-2'] }

    expect(DcqlPresentation.parse(presentation, { dcqlQuery })).toEqual(presentation)
  })

  test('fromDcqlPresentation reports a credential query id that is not in the query with the issue of parse', () => {
    const pidPresentation = {
      credential_format: 'dc+sd-jwt' as const,
      vct: 'https://example.com/pid',
      claims: {},
      cryptographic_holder_binding: true,
    }

    const fromDcqlPresentation = () =>
      DcqlPresentationResult.fromDcqlPresentation({ photo_id: [pidPresentation] }, { dcqlQuery })

    expect(fromDcqlPresentation).toThrow(DcqlValidationError)
    expect(fromDcqlPresentation).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'unknown_credential_query_id',
            path: ['photo_id'],
            message: "The presentation refers to the credential query id 'photo_id', which is not in 'credentials'",
          },
        ],
      })
    )
  })

  test('fromDcqlPresentation reports an empty array, and more than one presentation without multiple', () => {
    const pidPresentation = {
      credential_format: 'dc+sd-jwt' as const,
      vct: 'https://example.com/pid',
      claims: {},
      cryptographic_holder_binding: true,
    }

    expect(() => DcqlPresentationResult.fromDcqlPresentation({ pid: [] }, { dcqlQuery })).toThrow(
      expect.objectContaining({ issues: [expect.objectContaining({ code: 'empty_array', path: ['pid'] })] })
    )
    expect(() =>
      DcqlPresentationResult.fromDcqlPresentation({ pid: [pidPresentation, pidPresentation] }, { dcqlQuery })
    ).toThrow(
      expect.objectContaining({
        issues: [expect.objectContaining({ code: 'multiple_presentations_not_allowed', path: ['pid'] })],
      })
    )
  })

  test('fromDcqlPresentation matches vct_values with the vct or one of the aka_vcts of an SD-JWT VC, SD-JWT VC draft -28 Section 2.2.2.2', () => {
    const pid = {
      credential_format: 'dc+sd-jwt' as const,
      vct: 'https://example.com/national-pid',
      claims: {},
      cryptographic_holder_binding: true,
    }
    const match = (presentation: DcqlSdJwtVcCredential) =>
      DcqlPresentationResult.fromDcqlPresentation({ pid: presentation }, { dcqlQuery }).credential_matches.pid

    expect(match({ ...pid, vct: 'https://example.com/pid' }).success).toBe(true)
    expect(match({ ...pid, aka_vcts: ['https://example.com/other', 'https://example.com/pid'] }).success).toBe(true)
    expect(match({ ...pid, aka_vcts: ['https://example.com/other'] }).failed_credentials?.[0].meta).toStrictEqual({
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
    expect(match(pid).failed_credentials?.[0].meta).toStrictEqual({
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
  })

  test('validate throws the issues of a presentation that does not match, and of a missing presentation', () => {
    const pidPresentation = {
      credential_format: 'dc+sd-jwt' as const,
      vct: 'https://example.com/pid',
      claims: {},
      cryptographic_holder_binding: true,
    }
    const validate =
      (presentation: Parameters<typeof DcqlPresentationResult.fromDcqlPresentation>[0], query = dcqlQuery) =>
      () =>
        DcqlPresentationResult.validate(
          DcqlPresentationResult.fromDcqlPresentation(presentation, { dcqlQuery: query }),
          { dcqlQuery: query }
        )

    expect(validate({ pid: [{ ...pidPresentation, vct: 'https://example.com/other' }] })).toThrow(
      expect.objectContaining({
        issues: [
          expect.objectContaining({ code: 'vct_mismatch', path: ['pid', 0, 'vct'] }),
          expect.objectContaining({ code: 'missing_value', path: ['mdl'] }),
        ],
      })
    )
    expect(validate({ pid: [pidPresentation] })).toThrow(DcqlValidationError)
    expect(validate({ pid: [pidPresentation] })).toThrow(
      expect.objectContaining({ issues: [expect.objectContaining({ code: 'missing_value', path: ['mdl'] })] })
    )

    // A credential set with one option is not a choice, so it has the issues of its credential queries
    const queryWithPairedOption = DcqlQuery.parse({
      credentials: dcqlQuery.credentials,
      credential_sets: [{ options: [['pid', 'mdl']] }],
    })
    expect(validate({ pid: [pidPresentation] }, queryWithPairedOption)).toThrow(
      expect.objectContaining({ issues: [expect.objectContaining({ code: 'missing_value', path: ['mdl'] })] })
    )
  })

  test('validate throws the issues of a presentation that does not match, also when its credential query is matched', () => {
    const mdlPresentation = {
      credential_format: 'mso_mdoc' as const,
      doctype: 'org.iso.18013.5.1.mDL',
      namespaces: {},
      cryptographic_holder_binding: true,
    }
    const result = DcqlPresentationResult.fromDcqlPresentation(
      {
        pid: {
          credential_format: 'dc+sd-jwt',
          vct: 'https://example.com/pid',
          claims: {},
          cryptographic_holder_binding: true,
        },
        mdl: [mdlPresentation, { ...mdlPresentation, doctype: 'org.iso.18013.5.1.other' }],
      },
      { dcqlQuery }
    )

    expect(() => DcqlPresentationResult.validate(result, { dcqlQuery })).toThrow(
      expect.objectContaining({
        issues: [expect.objectContaining({ code: 'doctype_mismatch', path: ['mdl', 1, 'doctype'] })],
      })
    )
  })

  test('validate groups the issues of a required credential set by option', () => {
    const query = DcqlQuery.parse({
      credentials: dcqlQuery.credentials,
      credential_sets: [{ options: [['pid'], ['mdl']] }],
    })
    const presentation = {
      credential_format: 'dc+sd-jwt' as const,
      vct: 'https://example.com/other',
      claims: {},
      cryptographic_holder_binding: true,
    }

    expect(() =>
      DcqlPresentationResult.validate(
        DcqlPresentationResult.fromDcqlPresentation({ pid: [presentation] }, { dcqlQuery: query }),
        { dcqlQuery: query }
      )
    ).toThrow(
      expect.objectContaining({
        message: [
          'Invalid DCQL presentation',
          '  - Credential set 0 is required, none of the 2 options matches:',
          "    - Option 1: pid.0.vct: Expected vct to be 'https://example.com/pid' but received 'https://example.com/other' (vct_mismatch)",
          "    - Option 2: mdl: Expected a presentation for the credential query 'mdl' (missing_value)",
        ].join('\n'),
        issues: [
          expect.objectContaining({
            code: 'unsatisfied_credential_set',
            path: [],
            context: {
              credentialSetIndex: 0,
              branches: [
                [expect.objectContaining({ code: 'vct_mismatch', path: ['pid', 0, 'vct'] })],
                [expect.objectContaining({ code: 'missing_value', path: ['mdl'] })],
              ],
            },
          }),
        ],
      })
    )
  })

  test('validate groups the issues of the claim sets and trusted authorities of a presentation, with the result as sensitive', () => {
    const query = DcqlQuery.parse({
      credentials: [
        {
          id: 'pid',
          format: 'dc+sd-jwt',
          meta: { vct_values: ['https://example.com/pid'] },
          claims: [
            { id: 'age', path: ['age'], values: [18] },
            { id: 'birthdate', path: ['birthdate'] },
          ],
          claim_sets: [['age'], ['birthdate']],
          trusted_authorities: [
            { type: 'aki', values: ['issuer-key'] },
            { type: 'etsi_tl', values: ['https://tl.example.com'] },
          ],
        },
      ],
    })
    const result = DcqlPresentationResult.fromDcqlPresentation(
      {
        pid: {
          credential_format: 'dc+sd-jwt',
          vct: 'https://example.com/pid',
          claims: { age: 17 },
          cryptographic_holder_binding: true,
          authority: { type: 'aki', values: ['other-key'] },
        },
      },
      { dcqlQuery: query }
    )

    expect(() => DcqlPresentationResult.validate(result, { dcqlQuery: query })).toThrow(
      expect.objectContaining({
        message: [
          'Invalid DCQL presentation',
          '  - pid.0: Expected the claims of one of the claim sets, none of the 2 options matches:',
          "    - Option 1: pid.0.claims.age: Expected claim 'age' to be 18 (claim_values_mismatch)",
          "    - Option 2: pid.0.claims.birthdate: Expected claim 'birthdate' to be defined (claims_path_not_found)",
          '  - pid.0.authority: Expected the authority to match one of the trusted authorities, none of the 2 options matches:',
          "    - Option 1: pid.0.authority.values: Expected one of the trusted authority values to be 'issuer-key' but received 'other-key' (trusted_authority_mismatch)",
          "    - Option 2: pid.0.authority.type: Expected trusted authority type to be 'etsi_tl' but received 'aki' (trusted_authority_mismatch)",
        ].join('\n'),
        issues: [
          expect.objectContaining({
            code: 'unsatisfied_claim_sets',
            path: ['pid', 0],
            context: {
              branches: [
                [
                  expect.objectContaining({
                    code: 'claim_values_mismatch',
                    path: ['pid', 0, 'claims', 'age'],
                    context: { expected: [18], actual: 17 },
                  }),
                ],
                [expect.objectContaining({ code: 'claims_path_not_found', path: ['pid', 0, 'claims', 'birthdate'] })],
              ],
            },
          }),
          expect.objectContaining({ code: 'unsatisfied_trusted_authorities', path: ['pid', 0, 'authority'] }),
        ],
        sensitive: { dcqlPresentationResult: result },
      })
    )

    // A single claims query or trusted authority is not a choice, so it has the issues of its checks
    const queryWithoutChoices = DcqlQuery.parse({
      credentials: [
        {
          id: 'pid',
          format: 'dc+sd-jwt',
          meta: { vct_values: ['https://example.com/pid'] },
          claims: [{ path: ['age'], values: [18] }],
          trusted_authorities: [{ type: 'aki', values: ['issuer-key'] }],
        },
      ],
    })
    expect(() =>
      DcqlPresentationResult.validate(
        DcqlPresentationResult.fromDcqlPresentation(
          {
            pid: {
              credential_format: 'dc+sd-jwt',
              vct: 'https://example.com/pid',
              claims: { age: 17 },
              cryptographic_holder_binding: true,
              authority: { type: 'aki', values: ['other-key'] },
            },
          },
          { dcqlQuery: queryWithoutChoices }
        ),
        { dcqlQuery: queryWithoutChoices }
      )
    ).toThrow(
      expect.objectContaining({
        issues: [
          expect.objectContaining({ code: 'claim_values_mismatch', path: ['pid', 0, 'claims', 'age'] }),
          expect.objectContaining({ code: 'trusted_authority_mismatch', path: ['pid', 0, 'authority', 'values'] }),
        ],
      })
    )
  })

  test('parse reports a vp_token that is not JSON', () => {
    const parse = () => DcqlPresentation.parse('{', { dcqlQuery })

    expect(parse).toThrow(DcqlValidationError)
    expect(parse).toThrow(
      expect.objectContaining({
        issues: [expect.objectContaining({ code: 'invalid_format', path: [], context: { format: 'json' } })],
      })
    )
  })

  test('parse checks a JSON encoded vp_token against the query', () => {
    const presentation = { pid: ['pid-presentation'], mdl: ['mdl-presentation'] }
    expect(DcqlPresentation.parse(JSON.stringify(presentation), { dcqlQuery })).toEqual(presentation)

    expect(() =>
      DcqlPresentation.parse(JSON.stringify({ pid: ['pid-presentation'], photo_id: ['photo-id-presentation'] }), {
        dcqlQuery,
      })
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'unknown_credential_query_id',
            path: ['photo_id'],
            message: "The presentation refers to the credential query id 'photo_id', which is not in 'credentials'",
          },
          {
            severity: 'error',
            code: 'missing_value',
            path: ['mdl'],
            message: "Expected a presentation for the credential query 'mdl'",
            context: { expected: 'array' },
          },
        ],
      })
    )
  })

  test('parse reports more than one presentation without multiple, an id that is not a credential query, and a credential query without a presentation', () => {
    expect(() =>
      DcqlPresentation.parse(
        { pid: ['pid-presentation-1', 'pid-presentation-2'], photo_id: ['photo-id-presentation'] },
        { dcqlQuery }
      )
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'multiple_presentations_not_allowed',
            path: ['pid'],
            message: "Credential query 'pid' has 2 presentations, but allows only one without 'multiple'",
          },
          {
            severity: 'error',
            code: 'unknown_credential_query_id',
            path: ['photo_id'],
            message: "The presentation refers to the credential query id 'photo_id', which is not in 'credentials'",
          },
          {
            severity: 'error',
            code: 'missing_value',
            path: ['mdl'],
            message: "Expected a presentation for the credential query 'mdl'",
            context: { expected: 'array' },
          },
        ],
      })
    )
  })

  test('parse reports the first presentation of each credential query that is not the JSON type of its format', () => {
    const query = DcqlQuery.parse({
      credentials: [
        ...dcqlQuery.credentials,
        { id: 'diploma', format: 'ldp_vc', meta: { type_values: [['https://example.com/Diploma']] } },
        { id: 'membership', format: 'jwt_vc_json', meta: { type_values: [['https://example.com/Membership']] } },
        { id: 'legacy_pid', format: 'vc+sd-jwt', meta: { vct_values: ['https://example.com/pid'] } },
      ],
    })

    expect(() =>
      DcqlPresentation.parse(
        {
          pid: [{ presentation: 'as an object' }],
          mdl: ['mdl-presentation', { presentation: 'as an object' }, { presentation: 'as an object' }],
          diploma: ['diploma-presentation'],
          membership: [{ presentation: 'as an object' }],
          legacy_pid: [{ presentation: 'as an object' }],
        },
        { dcqlQuery: query }
      )
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['pid', 0],
            message: "Expected a presentation of format 'dc+sd-jwt' to be a string",
            context: { expected: 'string' },
          },
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['mdl', 1],
            message: "Expected a presentation of format 'mso_mdoc' to be a string",
            context: { expected: 'string' },
          },
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['diploma', 0],
            message: "Expected a presentation of format 'ldp_vc' to be an object",
            context: { expected: 'object' },
          },
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['membership', 0],
            message: "Expected a presentation of format 'jwt_vc_json' to be a string",
            context: { expected: 'string' },
          },
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['legacy_pid', 0],
            message: "Expected a presentation of format 'vc+sd-jwt' to be a string",
            context: { expected: 'string' },
          },
        ],
      })
    )

    // A presentation that is not in an array, as in earlier drafts, is reported at its credential query id
    expect(() =>
      DcqlPresentation.parse(
        { pid: { presentation: 'as an object' } },
        { dcqlQuery: DcqlQuery.parse({ credentials: [dcqlQuery.credentials[0]] }) }
      )
    ).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'invalid_type',
            path: ['pid'],
            message: "Expected a presentation of format 'dc+sd-jwt' to be a string",
            context: { expected: 'string' },
          },
        ],
      })
    )
  })

  test('parse reports a required credential set without an option that has a presentation for each of its credential queries', () => {
    const query = DcqlQuery.parse({
      credentials: [
        ...dcqlQuery.credentials,
        { id: 'photo_id', format: 'dc+sd-jwt', meta: { vct_values: ['https://example.com/photo_id'] } },
      ],
      credential_sets: [{ options: [['pid'], ['mdl']] }, { required: false, options: [['photo_id']] }],
    })

    expect(DcqlPresentation.parse({ mdl: ['mdl-presentation'] }, { dcqlQuery: query })).toEqual({
      mdl: ['mdl-presentation'],
    })
    expect(() => DcqlPresentation.parse({ photo_id: ['photo-id-presentation'] }, { dcqlQuery: query })).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'unsatisfied_credential_set',
            path: [],
            message: 'Credential set 0 is required',
            context: {
              credentialSetIndex: 0,
              branches: [
                [expect.objectContaining({ code: 'missing_value', path: ['pid'] })],
                [expect.objectContaining({ code: 'missing_value', path: ['mdl'] })],
              ],
            },
          },
        ],
      })
    )

    // An option is only satisfied with a presentation for each of its credential queries
    const queryWithPairedOption = DcqlQuery.parse({
      credentials: dcqlQuery.credentials,
      credential_sets: [{ options: [['pid', 'mdl']] }],
    })
    expect(() => DcqlPresentation.parse({ pid: ['pid-presentation'] }, { dcqlQuery: queryWithPairedOption })).toThrow(
      expect.objectContaining({
        issues: [
          {
            severity: 'error',
            code: 'missing_value',
            path: ['mdl'],
            message: "Expected a presentation for the credential query 'mdl'",
            context: { expected: 'array' },
          },
        ],
      })
    )

    // A credential query in more than one credential set is reported once
    const queryWithSharedCredentialQuery = DcqlQuery.parse({
      credentials: dcqlQuery.credentials,
      credential_sets: [{ options: [['pid']] }, { options: [['pid', 'mdl']] }],
    })
    expect(() => DcqlPresentation.parse({}, { dcqlQuery: queryWithSharedCredentialQuery })).toThrow(
      expect.objectContaining({
        issues: [
          expect.objectContaining({ code: 'missing_value', path: ['pid'] }),
          expect.objectContaining({ code: 'missing_value', path: ['mdl'] }),
        ],
      })
    )
  })
})

// Issue #512: undisclosed array elements are removed from a presentation, so the other elements move
describe('DCQL presentation with a claims path that selects an array element by its index', () => {
  const checkPresentation = (
    claims: DcqlClaimsQuery.W3cAndSdJwtVc[],
    data: DcqlSdJwtVcCredential.Claims,
    options: { strictArrayIndices?: boolean } = {}
  ) => {
    const dcqlQuery = DcqlQuery.parse({
      credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:example:pid'] }, claims }],
    })
    DcqlQuery.validate(dcqlQuery)

    const result = DcqlPresentationResult.fromDcqlPresentation(
      {
        pid: [
          {
            credential_format: 'dc+sd-jwt',
            vct: 'urn:example:pid',
            claims: { vct: 'urn:example:pid', ...data },
            cryptographic_holder_binding: true,
          },
        ],
      },
      { dcqlQuery, ...options }
    )
    return { dcqlQuery, result }
  }

  test('matches an element at the index or a lower one', () => {
    // A wallet asked for the second nationality discloses only that one, which is then the first element
    expect(checkPresentation([{ path: ['nationalities', 1] }], { nationalities: ['DE'] }).result.can_be_satisfied).toBe(
      true
    )
    expect(
      checkPresentation([{ path: ['nationalities', 1], values: ['DE'] }], { nationalities: ['DE', 'FR'] }).result
        .can_be_satisfied
    ).toBe(true)
  })

  test.each<{ claims: DcqlClaimsQuery.W3cAndSdJwtVc[]; data: DcqlSdJwtVcCredential.Claims; path: (string | number)[] }>(
    [
      {
        claims: [{ path: ['nationalities', 0], values: ['DE'] }],
        data: { nationalities: ['FR', 'DE'] },
        path: ['nationalities', 0],
      },
      {
        claims: [{ path: ['addresses', 0, 'country'] }],
        data: { addresses: [{}, { country: 'DE' }] },
        path: ['addresses', 0, 'country'],
      },
    ]
  )('does not match an element at a higher index for $claims.0.path', ({ claims, data, path }) => {
    const { dcqlQuery, result } = checkPresentation(claims, data)
    expect(result.can_be_satisfied).toBe(false)

    try {
      DcqlPresentationResult.validate(result, { dcqlQuery })
      expect.unreachable()
    } catch (error) {
      assert(error instanceof DcqlValidationError)
      expect(error.issues).toMatchObject([{ path: ['pid', 0, 'claims', ...path] }])
    }
  })

  test('matches only the element at the index when undisclosed elements are DcqlNotDisclosed', () => {
    const nationalities: Array<DcqlClaimValue | DcqlNotDisclosed> = [DcqlNotDisclosed, 'DE', DcqlNotDisclosed]

    expect(
      checkPresentation([{ path: ['nationalities', 1], values: ['DE'] }], { nationalities }).result.can_be_satisfied
    ).toBe(true)
    expect(
      checkPresentation([{ path: ['nationalities', 2], values: ['DE'] }], { nationalities }).result.can_be_satisfied
    ).toBe(false)
    expect(checkPresentation([{ path: ['nationalities', 0] }], { nationalities }).result.can_be_satisfied).toBe(false)
    expect(checkPresentation([{ path: ['nationalities', 3] }], { nationalities }).result.can_be_satisfied).toBe(false)
    expect(
      checkPresentation([{ path: ['nationalities', null], values: ['DE'] }], { nationalities }).result.can_be_satisfied
    ).toBe(true)
  })

  test('matches only the element at the index of an array without DcqlNotDisclosed with strictArrayIndices', () => {
    // Both nationalities were disclosed, so the second one is at index 1
    const data = { nationalities: ['DE', 'FR'] }

    expect(checkPresentation([{ path: ['nationalities', 1], values: ['DE'] }], data).result.can_be_satisfied).toBe(true)
    expect(
      checkPresentation([{ path: ['nationalities', 1], values: ['DE'] }], data, { strictArrayIndices: true }).result
        .can_be_satisfied
    ).toBe(false)
    expect(
      checkPresentation([{ path: ['nationalities', 1], values: ['FR'] }], data, { strictArrayIndices: true }).result
        .can_be_satisfied
    ).toBe(true)
    expect(
      checkPresentation([{ path: ['nationalities', 2] }], data, { strictArrayIndices: true }).result.can_be_satisfied
    ).toBe(false)
  })
})

describe('DCQL presentation for a credential query with a format that is not supported', () => {
  const dcqlQuery = DcqlQuery.parse({
    credentials: [
      { id: 'zk', format: 'mso_mdoc_zk' },
      { id: 'mdl', format: 'mso_mdoc' },
    ],
    credential_sets: [{ options: [['zk'], ['mdl']] }],
  })
  const mdl = {
    credential_format: 'mso_mdoc' as const,
    doctype: 'org.iso.18013.5.1.mDL',
    namespaces: {},
    cryptographic_holder_binding: true,
  }
  const unsupportedIssue = (path: (string | number)[]) => ({
    severity: 'error',
    code: 'unsupported',
    path,
    message:
      "Format 'mso_mdoc_zk' is not supported, expected one of 'mso_mdoc', 'dc+sd-jwt', 'vc+sd-jwt', 'jwt_vc_json', 'ldp_vc'",
    context: { supported: ['mso_mdoc', 'dc+sd-jwt', 'vc+sd-jwt', 'jwt_vc_json', 'ldp_vc'] },
  })

  test.each([
    ['a string', 'presentation'],
    ['an object', {}],
  ] as const)('parse rejects %s, also next to a presentation that satisfies the query', (_, presentation) => {
    const vpTokens: DcqlPresentation.Input[] = [
      { zk: [presentation] },
      { zk: [presentation], mdl: ['mdl-presentation'] },
    ]
    for (const vpToken of vpTokens) {
      expect(() => DcqlPresentation.parse(vpToken, { dcqlQuery })).toThrow(
        expect.objectContaining({ issues: [unsupportedIssue(['zk'])] })
      )
    }
  })

  test('fromDcqlPresentation does not match it, also next to a presentation that satisfies the query', () => {
    const zk = { ...mdl, credential_format: 'mso_mdoc_zk' } as never

    const allPresentations: Parameters<typeof DcqlPresentationResult.fromDcqlPresentation>[0][] = [
      { zk },
      { zk: [zk] },
      { zk: mdl },
      { zk, mdl },
    ]
    for (const presentations of allPresentations) {
      const result = DcqlPresentationResult.fromDcqlPresentation(presentations, { dcqlQuery })
      expect(result.can_be_satisfied).toBe(false)
      expect(result.credential_matches.zk.success).toBe(false)
      expect(() => DcqlPresentationResult.validate(result, { dcqlQuery })).toThrow(DcqlValidationError)
    }

    const result = DcqlPresentationResult.fromDcqlPresentation({ zk, mdl }, { dcqlQuery })
    expect(() => DcqlPresentationResult.validate(result, { dcqlQuery })).toThrow(
      expect.objectContaining({ issues: [unsupportedIssue(['zk', 0, 'credential_format'])] })
    )
  })

  test('a presentation for the other option of the credential set is valid', () => {
    expect(DcqlPresentation.parse({ mdl: ['mdl-presentation'] }, { dcqlQuery })).toEqual({ mdl: ['mdl-presentation'] })
    expect(DcqlPresentationResult.fromDcqlPresentation({ mdl }, { dcqlQuery }).can_be_satisfied).toBe(true)
  })
})

describe('DCQL presentation with disableTrustedAuthoritiesMatch, OpenID4VP 1.0 Section 6.1.1', () => {
  const pidQuery = {
    id: 'pid',
    format: 'dc+sd-jwt',
    meta: { vct_values: ['https://example.com/pid'] },
    claims: [{ path: ['age'], values: [18] }],
    trusted_authorities: [
      { type: 'aki', values: ['issuer-key'] },
      { type: 'etsi_tl', values: ['https://tl.example.com'] },
    ],
  } satisfies DcqlQuery.Input['credentials'][number]
  const dcqlQuery = DcqlQuery.parse({ credentials: [pidQuery] })
  const pid = {
    credential_format: 'dc+sd-jwt' as const,
    vct: 'https://example.com/pid',
    claims: { age: 18 },
    cryptographic_holder_binding: true,
  }
  const otherAuthority = { type: 'aki' as const, values: ['other-key'] as [string] }
  const matchingAuthority = { type: 'aki' as const, values: ['issuer-key'] as [string] }

  test.each([
    ['a missing', undefined],
    ['another', otherAuthority],
  ])('by default rejects a presentation with %s authority', (_, authority) => {
    for (const options of [{}, { disableTrustedAuthoritiesMatch: false }]) {
      const result = DcqlPresentationResult.fromDcqlPresentation(
        { pid: { ...pid, authority } },
        { dcqlQuery, ...options }
      )

      expect(result.can_be_satisfied).toBe(false)
      expect(() => DcqlPresentationResult.validate(result, { dcqlQuery })).toThrow(
        expect.objectContaining({ issues: [expect.objectContaining({ code: 'unsatisfied_trusted_authorities' })] })
      )
    }
  })

  test.each([
    ['a missing', undefined],
    ['another', otherAuthority],
    ['a matching', matchingAuthority],
  ])('accepts a presentation with %s authority, without a matched authority in the result', (_, authority) => {
    const result = DcqlPresentationResult.fromDcqlPresentation(
      { pid: { ...pid, authority } },
      { dcqlQuery, disableTrustedAuthoritiesMatch: true }
    )

    expect(result.can_be_satisfied).toBe(true)
    expect(result.credential_matches.pid.valid_credentials?.[0].trusted_authorities).toStrictEqual({ success: true })
    expect(DcqlPresentationResult.validate(result, { dcqlQuery })).toBe(result)
    expect(DcqlPresentationResult.parse(result)).toEqual(result)
  })

  test.each([
    ['format', { ...pid, credential_format: 'vc+sd-jwt' as const }, 'credential_format_mismatch'],
    ['meta', { ...pid, vct: 'https://example.com/other' }, 'vct_mismatch'],
    ['claims', { ...pid, claims: { age: 17 } }, 'claim_values_mismatch'],
    ['holder binding', { ...pid, cryptographic_holder_binding: false }, 'cryptographic_holder_binding_required'],
  ])(
    'still rejects a presentation that does not match the %s, with only the issue of that check',
    (_, presentation, code) => {
      const result = DcqlPresentationResult.fromDcqlPresentation(
        { pid: presentation },
        { dcqlQuery, disableTrustedAuthoritiesMatch: true }
      )

      expect(result.can_be_satisfied).toBe(false)
      expect(result.credential_matches.pid.failed_credentials?.[0].trusted_authorities).toStrictEqual({ success: true })
      expect(DcqlPresentationResult.parse(result)).toEqual(result)
      expect(() => DcqlPresentationResult.validate(result, { dcqlQuery })).toThrow(
        expect.objectContaining({ issues: [expect.objectContaining({ code })] })
      )
    }
  )

  test('still rejects a presentation for a format that is not supported', () => {
    const zkQuery = DcqlQuery.parse({
      credentials: [{ id: 'zk', format: 'mso_mdoc_zk', trusted_authorities: pidQuery.trusted_authorities }],
    })
    const result = DcqlPresentationResult.fromDcqlPresentation(
      { zk: { ...pid, credential_format: 'mso_mdoc_zk' } as never },
      { dcqlQuery: zkQuery, disableTrustedAuthoritiesMatch: true }
    )

    expect(result.can_be_satisfied).toBe(false)
    expect(() => DcqlPresentationResult.validate(result, { dcqlQuery: zkQuery })).toThrow(
      expect.objectContaining({ issues: [expect.objectContaining({ code: 'unsupported' })] })
    )
  })

  test('still rejects a presentation that leaves a required credential set unsatisfied', () => {
    const setsQuery = DcqlQuery.parse({
      credentials: [pidQuery, { ...pidQuery, id: 'other' }],
      credential_sets: [{ options: [['pid', 'other']] }],
    })
    const options = { dcqlQuery: setsQuery, disableTrustedAuthoritiesMatch: true }

    const result = DcqlPresentationResult.fromDcqlPresentation({ pid }, options)
    expect(result.can_be_satisfied).toBe(false)
    expect(() => DcqlPresentationResult.validate(result, { dcqlQuery: setsQuery })).toThrow(DcqlValidationError)

    expect(DcqlPresentationResult.fromDcqlPresentation({ pid, other: pid }, options).can_be_satisfied).toBe(true)
  })
})
