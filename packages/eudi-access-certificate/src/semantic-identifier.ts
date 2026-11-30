import type { AccessCertificateSubjectType } from './constants'
import type { SemanticIdentifier } from './types'
import type { AccessCertificateValidationIssue } from './validate'

const SEMANTIC_IDENTIFIER = /^([A-Z]{3}|[A-Z]{2}:)([A-Z]{2})(?:\+([A-Z0-9]{1,3}))?-(.+)$/

/**
 * Parse a semantic identifier per ETSI EN 319 412-1 clauses 5.1.3 and 5.1.4
 * (`<type><country>[+<subdivision>]-<identifier>`). Returns `undefined` when the
 * value does not follow that structure.
 */
export function parseSemanticIdentifier(value: string): SemanticIdentifier | undefined {
  const match = value.match(SEMANTIC_IDENTIFIER)
  if (!match) return undefined
  const [, type, countryCode, subdivision, identifier] = match
  return { value, type, countryCode, subdivision, identifier }
}

/**
 * The issue with the semantic identifier of a subject, i.e. the `serialNumber` of a natural
 * person or the `organizationIdentifier` of a legal person, or `undefined` when it is valid.
 *
 * @param subjectPath Path of the subject the identifier is an attribute of
 */
export function subjectIdentifierIssue(
  subjectType: AccessCertificateSubjectType,
  value: string | undefined,
  subjectPath: string[]
): AccessCertificateValidationIssue | undefined {
  const natural = subjectType === 'natural'
  const attribute = natural ? 'serialNumber' : 'organizationIdentifier'
  const issue = {
    severity: 'error' as const,
    path: [...subjectPath, attribute],
    // ETSI TS 119 475 table 3 puts the registered identifier of a natural person in the serialNumber
    requirement: natural ? 'GEN-6.6.1-10' : 'GEN-6.6.1-05',
  }
  if (!value) {
    return {
      ...issue,
      code: natural ? 'missing_serial_number' : 'missing_organization_identifier',
      message: `Subject ${attribute} is missing`,
    }
  }
  const identifier = parseSemanticIdentifier(value)
  if (!identifier) {
    return {
      ...issue,
      code: natural ? 'invalid_serial_number' : 'invalid_organization_identifier',
      message: `Subject ${attribute} "${value}" is not encoded as specified in ETSI EN 319 412-1 clause ${natural ? '5.1.3' : '5.1.4'}`,
    }
  }
  if (!natural && identifier.countryCode === 'GR') {
    return {
      ...issue,
      code: 'invalid_greece_country_code',
      message: `Subject ${attribute} must use the country code "EL" for Greece`,
    }
  }
  return undefined
}

/** Identity type references for legal persons (ETSI EN 319 412-1 clause 5.1.4) */
export const LEGAL_PERSON_IDENTIFIER_TYPES = ['VAT', 'NTR', 'PSD', 'LEI'] as const

/** Identity type references for natural persons (ETSI EN 319 412-1 clause 5.1.3) */
export const NATURAL_PERSON_IDENTIFIER_TYPES = ['PAS', 'IDC', 'PNO', 'TAX', 'TIN'] as const
