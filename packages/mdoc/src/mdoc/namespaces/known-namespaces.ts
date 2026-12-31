import { addValidationIssue, parseWithSchema } from '@owf/identity-common'
import { z } from 'zod'
import { InvalidDataElementsError } from '../errors'
import type { DocType } from '../models/doctype'
import type { IssuerNamespaces } from '../models/issuer-namespaces'
import type { Namespace } from '../models/namespace'
import { type EudiPidElements, eudiPidNamespace, zEudiPidElements } from './eudi-pid'
import { type MdlElements, mdlDocType, mdlNamespace, zMdlElements } from './mdl'

type KnownNamespaces = {
  [mdlNamespace]: MdlElements
  [eudiPidNamespace]: EudiPidElements
}

/**
 * The data elements that can be added to a namespace: typed for the namespaces of the mDL and the EU PID, and
 * anything for another namespace. All are optional, as a namespace can be added in parts.
 */
export type NamespaceElements<Name extends Namespace> = Name extends keyof KnownNamespaces
  ? Partial<KnownNamespaces[Name]>
  : Record<string | number, unknown>

const knownNamespaces: Array<{ docType: DocType; namespace: Namespace; schema: z.ZodObject }> = [
  { docType: mdlDocType, namespace: mdlNamespace, schema: zMdlElements },
  { docType: eudiPidNamespace, namespace: eudiPidNamespace, schema: zEudiPidElements },
]

/** `partial()` would also accept `undefined` as a value, which is then encoded */
const withoutRequiredElements = (schema: z.ZodObject) =>
  z.strictObject(
    Object.fromEntries(Object.entries(schema.shape).map(([key, value]) => [key, z.exactOptional(value)] as const))
  )

/**
 * Validate the namespaces to issue that have a schema. The required elements must be there when the namespace is the
 * one of `docType`, while another document type can use some of its elements.
 */
export function validateKnownNamespaces(docType: DocType, issuerNamespaces: IssuerNamespaces) {
  for (const known of knownNamespaces) {
    const items = issuerNamespaces.getIssuerNamespace(known.namespace)
    const isNamespaceOfDocType = docType === known.docType
    if (!items && !isNamespaceOfDocType) continue

    const schema = (isNamespaceOfDocType ? known.schema : withoutRequiredElements(known.schema)).superRefine(
      ({ issuing_country: country, issuing_jurisdiction: jurisdiction }, ctx) => {
        // ISO/IEC 18013-5 7.2.1 and PID Rulebook 2.5: the first part of the code is the issuing country
        if (country === undefined || jurisdiction === undefined || String(jurisdiction).slice(0, 2) === country) return
        addValidationIssue(ctx, {
          code: 'invalid_value',
          message: 'issuing_jurisdiction must be a subdivision of issuing_country',
          path: ['issuing_jurisdiction'],
          context: {},
        })
      }
    )

    const result = parseWithSchema(
      schema,
      Object.fromEntries((items ?? []).map((item) => [item.elementIdentifier, item.elementValue]))
    )
    if (!result.success) {
      throw new InvalidDataElementsError(`Invalid data elements in namespace '${known.namespace}'`, {
        issues: result.issues,
      })
    }
  }
}
