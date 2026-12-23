import type { z } from 'zod'
import { DcqlValidationError } from '../dcql-error/e-dcql.js'
import { runCredentialQuery } from '../dcql-parser/dcql-credential-query-result.js'
import { getCredentialQueryById } from '../dcql-query/m-dcql-credential-query.js'
import {
  matchCredentialSets,
  missingPresentation,
  unmatchedCredentialQueryIssues,
} from '../dcql-query/m-dcql-credential-set-query.js'
import type { DcqlQuery } from '../dcql-query/m-dcql-query.js'
import { DcqlQueryResult } from '../dcql-query-result/m-dcql-query-result.js'
import { choiceIssues, DCQL_VALIDATION_CODES, type DcqlValidationIssue, hasOwn, parseWithIssues } from '../u-dcql.js'
import type { DcqlCredentialPresentation } from './m-dcql-credential-presentation.js'

export namespace DcqlPresentationResult {
  export const zModel = DcqlQueryResult.zModel.omit({ credentials: true })

  export type Input = z.input<typeof zModel>
  export type Output = z.output<typeof zModel>

  /**
   * @throws {DcqlValidationError} with the `issues` of the input when it is not a presentation result
   */
  export const parse = (input: Input | DcqlQueryResult): Output => {
    return parseWithIssues(zModel, input, 'DCQL presentation result')
  }

  /**
   * Query if the presentation record can be satisfied by the provided presentations
   * considering the dcql query
   *
   * A claims path that selects an array element by its index matches an element at that index or a lower one, as
   * undisclosed elements are removed from a presentation. Give undisclosed elements as {@link DcqlNotDisclosed} to keep
   * the positions, so that only the element at the index is checked. With `strictArrayIndices`, the arrays of all
   * presentations keep the positions of the credential, also those without `DcqlNotDisclosed`, such as an array of
   * which every element was disclosed.
   *
   * With `disableTrustedAuthoritiesMatch`, the `trusted_authorities` of the query are not matched and the `authority`
   * of a presentation is ignored. The caller then has to check itself that each presentation matches one of the
   * `trusted_authorities` of its credential query, as `can_be_satisfied` and {@link validate} do not cover it. The
   * `trusted_authorities` result of a presentation is then `{ success: true }` without a `valid_trusted_authority`, as
   * for a query without `trusted_authorities`, which does not mean that an authority matched. All other checks still
   * apply. Default `false`.
   *
   * @throws {DcqlValidationError} with the issue of a presentation that the query does not allow
   */
  export const fromDcqlPresentation = (
    dcqlPresentation: Record<string, DcqlCredentialPresentation | DcqlCredentialPresentation[]>,
    ctx: { dcqlQuery: DcqlQuery; strictArrayIndices?: boolean; disableTrustedAuthoritiesMatch?: boolean }
  ): Output => {
    const { dcqlQuery, strictArrayIndices, disableTrustedAuthoritiesMatch } = ctx

    const queriesResults = Object.entries(dcqlPresentation).map(([credentialQueryId, presentations]) => {
      const { credentialQuery, issue } = getCredentialQueryById(dcqlQuery, credentialQueryId)
      if (!credentialQuery) throw invalidPresentation(issue)

      if (Array.isArray(presentations)) {
        if (presentations.length === 0) {
          throw invalidPresentation({
            code: DCQL_VALIDATION_CODES.EMPTY_ARRAY,
            path: [credentialQueryId],
            message: `Credential query '${credentialQueryId}' has an empty array of presentations`,
          })
        }

        if (!credentialQuery.multiple && presentations.length > 1) {
          throw invalidPresentation({
            code: DCQL_VALIDATION_CODES.MULTIPLE_PRESENTATIONS_NOT_ALLOWED,
            path: [credentialQueryId],
            message: `Credential query '${credentialQueryId}' has ${presentations.length} presentations, but allows only one without 'multiple'`,
          })
        }
      }

      return runCredentialQuery(credentialQuery, {
        presentation: true,
        strictArrayIndices,
        disableTrustedAuthoritiesMatch,
        credentials: presentations ? (Array.isArray(presentations) ? presentations : [presentations]) : [],
      })
    })

    const { credentialSets, isSatisfied } = matchCredentialSets(
      dcqlQuery,
      (credentialQueryId) =>
        queriesResults.find((result) => result.credential_query_id === credentialQueryId)?.success === true
    )

    const dqclQueryMatched =
      // We require that all the submitted presentations match with the queries
      // So we must have success for all queries, and we don't allow failed_credentials
      queriesResults.every((result) => result.success && !result.failed_credentials) && isSatisfied

    return {
      // NOTE: can_be_satisfied is maybe not the best term, because we return false if it can be
      // satisfied, but one of the provided presentations did not match
      can_be_satisfied: dqclQueryMatched,
      credential_sets: credentialSets,
      credential_matches: Object.fromEntries(queriesResults.map((result) => [result.credential_query_id, result])),
    }
  }

  /**
   * @throws {DcqlValidationError} with the issues of the presentations that do not match their credential query, of the
   * required credential queries without a presentation, and of the required credential sets without a matching option.
   * A choice of the query, as credential sets, claim sets and trusted authorities, has the issues of each of its options
   * as `branches`. The paths point into the presentation the result was made from.
   */
  export const validate = (dcqlQueryResult: DcqlPresentationResult, ctx: { dcqlQuery: DcqlQuery }) => {
    if (!dcqlQueryResult.can_be_satisfied) {
      throw new DcqlValidationError('Invalid DCQL presentation', {
        issues: unsatisfiedIssues(dcqlQueryResult, ctx.dcqlQuery),
        sensitive: { dcqlPresentationResult: dcqlQueryResult },
      })
    }

    return dcqlQueryResult satisfies Output
  }
}
export type DcqlPresentationResult = DcqlPresentationResult.Output

const withPath = (path: (string | number)[], issues: DcqlValidationIssue[]) =>
  issues.map((issue) => ({ ...issue, path: [...path, ...issue.path] }))

// The issues of the presentations of a credential query that do not match it, with their path in the presentation
const failedPresentationIssues = (match: DcqlPresentationResult['credential_matches'][string]) =>
  (match.failed_credentials ?? []).flatMap(({ input_credential_index, meta, claims, trusted_authorities }) => {
    const path = [match.credential_query_id, input_credential_index]

    return [
      ...(meta.success ? [] : withPath(path, meta.issues)),
      ...(claims.success
        ? []
        : choiceIssues(
            claims.failed_claim_sets.map((claimSet) => withPath(path, claimSet.issues)),
            (branches): DcqlValidationIssue => ({
              severity: 'error',
              code: DCQL_VALIDATION_CODES.UNSATISFIED_CLAIM_SETS,
              path,
              message: 'Expected the claims of one of the claim sets',
              context: { branches },
            })
          )),
      ...(trusted_authorities.success
        ? []
        : choiceIssues(
            trusted_authorities.failed_trusted_authorities.map((authority) => withPath(path, authority.issues)),
            (branches): DcqlValidationIssue => ({
              severity: 'error',
              code: DCQL_VALIDATION_CODES.UNSATISFIED_TRUSTED_AUTHORITIES,
              path: [...path, 'authority'],
              message: 'Expected the authority to match one of the trusted authorities',
              context: { branches },
            })
          )),
    ]
  })

const unsatisfiedIssues = (result: DcqlPresentationResult, dcqlQuery: DcqlQuery) => {
  const matches = result.credential_matches
  const reported = new Set<string>()

  const issues = unmatchedCredentialQueryIssues(
    dcqlQuery,
    (id) => hasOwn(matches, id) && matches[id].success,
    (id) => {
      reported.add(id)
      return hasOwn(matches, id) ? failedPresentationIssues(matches[id]) : [missingPresentation(id)]
    }
  )

  // A presentation that does not match fails the whole presentation, also when its credential query is matched
  for (const match of Object.values(matches)) {
    if (!reported.has(match.credential_query_id)) issues.push(...failedPresentationIssues(match))
  }

  return issues
}

const invalidPresentation = (issue: Omit<DcqlValidationIssue, 'severity'>) =>
  new DcqlValidationError('Invalid DCQL presentation', {
    issues: [{ severity: 'error', ...issue } as DcqlValidationIssue],
  })
