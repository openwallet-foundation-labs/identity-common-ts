import { z } from 'zod'
import {
  asNonEmptyArrayOrUndefined,
  choiceIssues,
  DCQL_VALIDATION_CODES,
  type DcqlValidationIssue,
  isObject,
  type NonEmptyArray,
  zIdString,
  zJsonTypes,
  zNonEmptyArray,
} from '../u-dcql.js'

/**
 * A Credential Set Query is an object representing
 * a request for one or more credentials to satisfy a particular use case with the Verifier.
 */
export namespace CredentialSetQuery {
  export const zModel = z.object({
    options: zNonEmptyArray(zNonEmptyArray(zIdString)).describe(
      'REQUIRED. A non-empty array, where each value in the array is a list of Credential Query identifiers representing one set of Credentials that satisfies the use case. The value of each element in the options array is a non-empty array of identifiers.'
    ),
    required: z
      .boolean()
      .default(true)
      .describe(
        `OPTIONAL. Boolean which indicates whether this set of Credentials is required to satisfy the particular use case at the Verifier. If omitted, the default value is 'true'.`
      ),
    purpose: zJsonTypes<string | number | Record<string, unknown>>(
      'a string, a number or an object',
      (value) => typeof value === 'string' || typeof value === 'number' || isObject(value)
    )
      .optional()
      .describe('OPTIONAL. A string, number or object specifying the purpose of the query.'),
  })

  export type Input = z.input<typeof zModel>
  export type Output = z.output<typeof zModel>
}
export type CredentialSetQuery = CredentialSetQuery.Output

/**
 * OpenID4VP 1.0 Section 6.4.2: without `credential_sets` every credential query is requested, otherwise an option of
 * each required credential set. `isMatched` tells whether a credential query is matched.
 */
export function matchCredentialSets(
  dcqlQuery: { credentials: { id: string }[]; credential_sets?: CredentialSetQuery[] },
  isMatched: (credentialQueryId: string) => boolean
) {
  const credentialSets = dcqlQuery.credential_sets?.map((set) => {
    const matchingOptions = set.options.filter((option) => option.every(isMatched))

    return {
      ...set,
      matching_options: asNonEmptyArrayOrUndefined(matchingOptions),
    }
  }) as NonEmptyArray<CredentialSetQuery & { matching_options: NonEmptyArray<string[]> | undefined }> | undefined

  const isSatisfied = credentialSets
    ? credentialSets.every((set) => !set.required || set.matching_options)
    : dcqlQuery.credentials.every(({ id }) => isMatched(id))

  return { credentialSets, isSatisfied }
}

/** The issue of a credential query without a presentation */
export const missingPresentation = (credentialQueryId: string): DcqlValidationIssue => ({
  severity: 'error',
  code: 'missing_value',
  path: [credentialQueryId],
  message: `Expected a presentation for the credential query '${credentialQueryId}'`,
  context: { expected: 'array' },
})

/**
 * The issues of the requested credential queries that are not matched (OpenID4VP 1.0 Section 6.4.2): of each credential
 * query without `credential_sets`, else of the options of each required credential set without a matched option
 */
export function unmatchedCredentialQueryIssues(
  dcqlQuery: { credentials: { id: string }[]; credential_sets?: CredentialSetQuery[] },
  isMatched: (credentialQueryId: string) => boolean,
  credentialQueryIssues: (credentialQueryId: string) => DcqlValidationIssue[]
): DcqlValidationIssue[] {
  // The same issues for a credential query in more than one credential set, so they can be reported once
  const issuesById = new Map<string, DcqlValidationIssue[]>()
  const issuesOf = (id: string) => {
    const issues = issuesById.get(id) ?? credentialQueryIssues(id)
    issuesById.set(id, issues)
    return issues
  }
  const optionIssues = (option: string[]) => option.filter((id) => !isMatched(id)).flatMap(issuesOf)

  const { credentialSets } = matchCredentialSets(dcqlQuery, isMatched)
  if (!credentialSets) return optionIssues(dcqlQuery.credentials.map(({ id }) => id))

  const issues = credentialSets.flatMap((credentialSet, credentialSetIndex) =>
    !credentialSet.required || credentialSet.matching_options
      ? []
      : choiceIssues(credentialSet.options.map(optionIssues), (branches) => ({
          severity: 'error',
          code: DCQL_VALIDATION_CODES.UNSATISFIED_CREDENTIAL_SET,
          path: [],
          message: `Credential set ${credentialSetIndex} is required`,
          context: { credentialSetIndex, branches },
        }))
  )
  return [...new Set(issues)]
}
