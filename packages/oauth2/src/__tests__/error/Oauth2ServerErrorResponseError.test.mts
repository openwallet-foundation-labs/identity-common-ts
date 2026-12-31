import { addValidationIssue, parseWithSchema } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import z from 'zod'
import { Oauth2ServerErrorResponseError } from '../../error/Oauth2ServerErrorResponseError.js'

const errorResponse = { error: 'invalid_request', error_description: 'Invalid request.' }

function errorOf(schema: z.ZodType, value: unknown, options: { schema?: z.ZodType } = { schema }) {
  const parsed = parseWithSchema(schema, value)
  if (parsed.success) throw new Error('Expected the value not to validate')
  return Oauth2ServerErrorResponseError.fromValidationIssues(errorResponse, parsed.issues, options)
}

const issuesOf = (...args: Parameters<typeof errorOf>) => errorOf(...args).errorResponse.owf_validation_issues

describe('Oauth2ServerErrorResponseError.fromValidationIssues', () => {
  test('sends the code and path, and keeps the message of the issue in the error message only', () => {
    const error = errorOf(z.object({ code: z.string() }), { code: 5 })

    expect(error.errorResponse).toEqual({
      ...errorResponse,
      owf_validation_issues: [{ code: 'invalid_type', path: ['code'] }],
    })
    expect(error.message).toContain('- code: expected string')
    expect(error.message).not.toContain('owf_validation_issues')
  })

  test('does not send a key the client chose', () => {
    const schema = z.object({ claims: z.record(z.string(), z.object({ name: z.string() })) })
    const error = errorOf(schema, { claims: { 'chosen-key': { name: 5 } } })

    expect(error.errorResponse.owf_validation_issues).toEqual([{ code: 'invalid_type', path: ['claims'] }])
    expect(JSON.stringify(error.errorResponse)).not.toContain('chosen-key')
    expect(error.message).toContain('chosen-key')
  })

  test('does not send the keys of a strict object that are not allowed', () => {
    expect(issuesOf(z.strictObject({}), { 'chosen-key': 'chosen-value' })).toEqual([
      { code: 'unrecognized_keys', path: [] },
    ])
  })

  test('does not send a value in the message or context of an issue', () => {
    const schema = z.object({ typ: z.string() }).superRefine(({ typ }, ctx) =>
      addValidationIssue(ctx, {
        code: 'invalid_typ',
        path: ['typ'],
        message: `Invalid typ ${typ}`,
        context: { expected: ['jwt'], actual: typ },
      })
    )
    expect(issuesOf(schema, { typ: 'chosen-value' })).toEqual([{ code: 'invalid_typ', path: ['typ'] }])
  })

  // A key of the prototype of the shape is not one of the schema
  test.each(['constructor', 'toString', '0'])('does not send the key %s of a loose object', (key) => {
    const schema = z.looseObject({ a: z.string().optional() }).superRefine((value, ctx) => {
      for (const name of Object.keys(value)) {
        addValidationIssue(ctx, { code: 'not_allowed', path: [name], message: 'Not allowed' })
      }
    })
    expect(issuesOf(schema, { [key]: 1 })).toEqual([{ code: 'not_allowed', path: [] }])
  })

  test('keeps the path in nested, wrapped and combined schemas', () => {
    const inner = z.object({ value: z.string() })
    const schema = z.object({
      list: z.array(inner).optional(),
      tuple: z.tuple([z.string()], inner).nullable(),
      both: z.intersection(z.looseObject({}), inner).readonly(),
      piped: inner.transform((value) => value).default({ value: '' }),
      lazy: z.lazy(() => inner),
    })
    const invalid = { value: 5 }

    expect(
      issuesOf(schema, { list: [invalid], tuple: ['', invalid], both: invalid, piped: invalid, lazy: invalid })
    ).toEqual(
      [
        ['list', 0, 'value'],
        ['tuple', 1, 'value'],
        ['both', 'value'],
        ['piped', 'value'],
        ['lazy', 'value'],
      ].map((path) => ({ code: 'invalid_type', path }))
    )
  })

  test('sends the issues of each member of a union, without the keys the client chose', () => {
    const schema = z.union([z.object({ a: z.string() }), z.object({ b: z.record(z.string(), z.string()) })])

    expect(issuesOf(schema, { b: { 'chosen-key': 5 } })).toEqual([
      {
        code: 'invalid_value',
        path: [],
        branches: [[{ code: 'missing_value', path: ['a'] }], [{ code: 'invalid_type', path: ['b'] }]],
      },
    ])
  })

  test('leaves out the path without a schema', () => {
    expect(issuesOf(z.record(z.string(), z.string()), { 'chosen-key': 5 }, {})).toEqual([{ code: 'invalid_type' }])
  })

  test('sends at most five issues, so the response does not grow with the request', () => {
    expect(issuesOf(z.array(z.string()), Array(1000).fill(5))).toHaveLength(5)
  })
})
