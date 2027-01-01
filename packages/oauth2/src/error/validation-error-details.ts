import type { ValidationIssue } from '@owf/identity-common'
import type z from 'zod'

/** How many issues are sent at each level, so the length of the response doesn't grow with the request */
const MAX_ISSUES = 5

/**
 * What an error response says about an issue of a request that does not validate. It never has a key or value of the
 * request.
 */
export interface Oauth2ErrorResponseValidationIssue {
  /** Stable code of the issue, e.g. `missing_value`, see `SCHEMA_VALIDATION_CODES` of `@owf/identity-common` */
  code: string

  /**
   * Location of the issue in the request. It ends before the first key that the request chose itself, and is absent
   * when the location is not known.
   */
  path?: (string | number)[]

  /** The issues of each alternative, when the request must match one of several and matches none */
  branches?: Oauth2ErrorResponseValidationIssue[][]
}

/**
 * The issues as an error response can have them. `message` and `context` are left out, and `path` is limited to the
 * keys of `schema`, as all of them can contain keys and values of the request.
 */
export function toErrorResponseValidationIssues(
  issues: readonly ValidationIssue[],
  schema?: z.core.$ZodType
): Oauth2ErrorResponseValidationIssue[] {
  return issues
    .filter((issue) => issue.severity === 'error')
    .slice(0, MAX_ISSUES)
    .map((issue) => {
      const branches = (issue.context as { branches?: ValidationIssue[][] } | undefined)?.branches
      return {
        code: issue.code,
        ...(schema ? { path: schemaPath(schema, issue.path) } : {}),
        ...(branches?.length
          ? { branches: branches.map((branch) => toErrorResponseValidationIssues(branch, schema)) }
          : {}),
      }
    })
}

/** The part of the path up to the first key that the schema does not define */
function schemaPath(schema: z.core.$ZodType, path: ValidationIssue['path']): (string | number)[] {
  let schemas = [schema]
  for (const [index, key] of path.entries()) {
    schemas = schemas.flatMap((current) => schemasAt(current, key))
    if (!schemas.length) return path.slice(0, index)
  }
  return path
}

/** The schemas of the value at `key`. None for a key the schema does not define, such as one of a record. */
function schemasAt(schema: z.core.$ZodType, key: string | number): z.core.$ZodType[] {
  const { def } = (schema as z.core.$ZodTypes)._zod
  switch (def.type) {
    case 'object':
      return Object.entries(def.shape).flatMap(([name, value]) => (name === key ? [value] : []))
    case 'array':
      return typeof key === 'number' ? [def.element] : []
    case 'tuple': {
      const item = typeof key === 'number' ? (def.items[key] ?? def.rest) : undefined
      return item ? [item] : []
    }
    case 'union':
      return def.options.flatMap((option) => schemasAt(option, key))
    case 'intersection':
      return [def.left, def.right].flatMap((side) => schemasAt(side, key))
    case 'pipe':
      return [def.in, def.out].flatMap((side) => schemasAt(side, key))
    case 'optional':
    case 'nullable':
    case 'default':
    case 'prefault':
    case 'nonoptional':
    case 'readonly':
    case 'catch':
      return schemasAt(def.innerType, key)
    case 'lazy':
      return schemasAt(def.getter(), key)
    default:
      return []
  }
}
