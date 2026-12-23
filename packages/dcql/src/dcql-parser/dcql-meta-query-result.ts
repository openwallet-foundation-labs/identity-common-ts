import { errorMessageValue, zNonEmptyString } from '@owf/identity-common'
import { z } from 'zod'
import { DcqlCredentialQuery, unsupportedFormatIssue } from '../dcql-query/m-dcql-credential-query.js'
import type { DcqlMetaResult } from '../dcql-query-result/m-meta-result.js'
import { addDcqlIssue, DCQL_VALIDATION_CODES, parseDcql, zMatch, zNonEmptyArray } from '../u-dcql.js'
import type { DcqlCredential } from '../u-dcql-credential.js'

const quoteType = (type: unknown) => `'${errorMessageValue(String(type))}'`

const zCredentialFormat = <Format extends string>(format: Format) =>
  zMatch<Format>(
    (value) => value === format,
    (value) => ({
      code: DCQL_VALIDATION_CODES.CREDENTIAL_FORMAT_MISMATCH,
      message: `Expected credential format to be '${format}' but received ${quoteType(value)}`,
      context: { expected: format, actual: value },
    })
  )

const getCryptographicHolderBindingValue = (credentialQuery: DcqlCredentialQuery) =>
  z.object({
    cryptographic_holder_binding: credentialQuery.require_cryptographic_holder_binding
      ? zMatch<true>(
          (value) => value === true,
          (value) => ({
            code: DCQL_VALIDATION_CODES.CRYPTOGRAPHIC_HOLDER_BINDING_REQUIRED,
            message: `Expected cryptographic_holder_binding to be true (because credential query '${credentialQuery.id}' requires cryptographic holder binding), but received ${errorMessageValue(String(value))}`,
          })
        )
      : z.boolean(),
  })

const getMdocMetaParser = (credentialQuery: DcqlCredentialQuery.Mdoc) => {
  const doctypeValue = credentialQuery.meta?.doctype_value
  const zDoctype = doctypeValue
    ? zMatch<string>(
        (value) => value === doctypeValue,
        (value) => ({
          code: DCQL_VALIDATION_CODES.DOCTYPE_MISMATCH,
          message: `Expected doctype to be '${doctypeValue}' but received ${quoteType(value)}`,
          context: { expected: doctypeValue, actual: value },
        })
      )
    : z.string('Expected doctype to be defined')

  return getCryptographicHolderBindingValue(credentialQuery).extend({
    credential_format: zCredentialFormat('mso_mdoc'),
    doctype: zDoctype,
  })
}

const vctMismatch = (vctValues: string[], vct: unknown, akaVcts?: string[]) => ({
  code: DCQL_VALIDATION_CODES.VCT_MISMATCH,
  message: `Expected ${akaVcts ? 'vct or one of aka_vcts' : 'vct'} to be ${vctValues.map(quoteType).join(' | ')} but received ${[vct, ...(akaVcts ?? [])].map(quoteType).join(', ')}`,
  context: { expected: vctValues, actual: vct, ...(akaVcts ? { aka_vcts: akaVcts } : {}) },
})

const getSdJwtVcMetaParser = (credentialQuery: DcqlCredentialQuery.SdJwtVc) => {
  const vctValues = credentialQuery.meta?.vct_values

  return getCryptographicHolderBindingValue(credentialQuery)
    .extend({
      credential_format: zCredentialFormat(credentialQuery.format),
      vct: vctValues
        ? zMatch<string>(
            (value) => typeof value === 'string',
            (value) => vctMismatch(vctValues, value)
          )
        : z.string({
            error: (issue) =>
              issue.input === undefined ? 'Expected vct to be defined' : 'Expected vct to be a string',
          }),
      aka_vcts: z.array(zNonEmptyString).optional(),
    })
    .superRefine(
      ({ vct, aka_vcts }, ctx) => {
        // SD-JWT VC draft -28 Section 2.2.2.2: a credential is of the type of its vct and of each of its aka_vcts
        if (!vctValues || [vct, ...(aka_vcts ?? [])].some((type) => vctValues.includes(type))) return

        addDcqlIssue(ctx, { ...vctMismatch(vctValues, vct, aka_vcts), path: ['vct'] })
      },
      // Also runs when another field, e.g. cryptographic_holder_binding, has an aborting issue
      {
        when: ({ issues }) =>
          issues.every(({ path = [] }) => path.length > 0 && path[0] !== 'vct' && path[0] !== 'aka_vcts'),
      }
    )
}

const getW3cVcMetaParser = (credentialQuery: DcqlCredentialQuery.W3cVc) => {
  const typeValues = credentialQuery.meta?.type_values

  return getCryptographicHolderBindingValue(credentialQuery).extend({
    credential_format: zCredentialFormat(credentialQuery.format),
    type: typeValues
      ? zMatch<string[]>(
          (type) => Array.isArray(type) && typeValues.some((values) => values.every((value) => type.includes(value))),
          (type) => ({
            code: DCQL_VALIDATION_CODES.TYPE_MISMATCH,
            message: `Expected type to include all values from one of the following subsets: ${typeValues
              .map((values) => `[${values.join(', ')}]`)
              .join(' | ')}`,
            context: { expected: typeValues, actual: type },
          })
        )
      : zNonEmptyArray(z.string()),
  })
}

export const getMetaParser = (credentialQuery: DcqlCredentialQuery.SupportedFormat) => {
  if (credentialQuery.format === 'mso_mdoc') {
    return getMdocMetaParser(credentialQuery)
  }

  if (credentialQuery.format === 'dc+sd-jwt') {
    return getSdJwtVcMetaParser(credentialQuery)
  }

  if (credentialQuery.format === 'vc+sd-jwt') {
    if (credentialQuery.meta && 'type_values' in credentialQuery.meta) {
      return getW3cVcMetaParser(credentialQuery as DcqlCredentialQuery.W3cVc)
    }

    return getSdJwtVcMetaParser(credentialQuery as DcqlCredentialQuery.SdJwtVc)
  }

  return getW3cVcMetaParser(credentialQuery)
}

export const runMetaQuery = (credentialQuery: DcqlCredentialQuery, credential: DcqlCredential): DcqlMetaResult => {
  // The query can't be evaluated, so no credential matches it, also not one with the same format
  if (!DcqlCredentialQuery.isSupportedFormat(credentialQuery)) {
    return {
      success: false,
      issues: [{ severity: 'error', ...unsupportedFormatIssue(credentialQuery.format), path: ['credential_format'] }],
    }
  }

  const metaParser = getMetaParser(credentialQuery)
  const parseResult = parseDcql(metaParser, credential)

  if (!parseResult.success) {
    return {
      success: false,
      issues: parseResult.issues,
    }
  }

  return {
    success: true,
    output: parseResult.data,
  }
}
