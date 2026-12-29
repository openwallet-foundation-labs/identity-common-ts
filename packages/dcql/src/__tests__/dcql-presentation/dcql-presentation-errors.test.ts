import { describe, expect, it } from 'vitest'
import { DcqlError } from '../../dcql-error/e-base.js'
import { DcqlPresentation } from '../../dcql-presentation/m-dcql-presentation.js'
import { DcqlPresentationResult } from '../../dcql-presentation/m-dcql-presentation-result.js'
import { DcqlQuery } from '../../dcql-query/m-dcql-query.js'
import type { DcqlValidationIssue } from '../../u-dcql.js'

const dcqlIssue = (code: DcqlError['issues'][number]['code'], fields: Partial<DcqlValidationIssue> = {}) =>
  expect.objectContaining({ name: DcqlError.name, issues: [expect.objectContaining({ code, ...fields })] })

const dcqlQuery = DcqlQuery.parse({
  credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] }, claims: [{ path: ['name'] }] }],
})
const presentation = {
  credential_format: 'dc+sd-jwt' as const,
  vct: 'pid',
  claims: { name: 'Jane' },
  cryptographic_holder_binding: true,
}

describe('DcqlPresentation.parse', () => {
  it('rejects a string that is not JSON', () => {
    expect(() => DcqlPresentation.parse('{')).toThrow(dcqlIssue('invalid_format', { context: { format: 'json' } }))
  })
})

describe('DcqlPresentationResult.fromDcqlPresentation', () => {
  it('rejects a presentation for a credential query that is not in the query', () => {
    expect(() => DcqlPresentationResult.fromDcqlPresentation({ other: presentation }, { dcqlQuery })).toThrow(
      dcqlIssue('unknown_credential_query_id', { path: ['other'] })
    )
  })

  it('rejects an empty array of presentations', () => {
    expect(() => DcqlPresentationResult.fromDcqlPresentation({ pid: [] }, { dcqlQuery })).toThrow(
      dcqlIssue('empty_array', { path: ['pid'] })
    )
  })

  it('rejects several presentations for a credential query without multiple', () => {
    expect(() =>
      DcqlPresentationResult.fromDcqlPresentation({ pid: [presentation, presentation] }, { dcqlQuery })
    ).toThrow(dcqlIssue('multiple_presentations_not_allowed', { path: ['pid'] }))
  })
})

describe('DcqlPresentationResult.validate', () => {
  it('rejects a presentation result that does not satisfy the query', () => {
    const result = DcqlPresentationResult.fromDcqlPresentation(
      { pid: { ...presentation, vct: 'other' } },
      { dcqlQuery }
    )

    expect(() => DcqlPresentationResult.validate(result, { dcqlQuery })).toThrow(dcqlIssue('vct_mismatch'))
  })
})

describe('DcqlQuery.query', () => {
  it('rejects a claim set of a query that was not parsed that refers to an unknown claim', () => {
    const query = {
      credentials: [{ ...dcqlQuery.credentials[0], claims: [{ id: 'name', path: ['name'] }], claim_sets: [['age']] }],
    } as DcqlQuery

    expect(() => DcqlQuery.query(query, [presentation])).toThrow(
      dcqlIssue('unknown_claim_id', { path: ['claim_sets', 0, 0] })
    )
  })
})
