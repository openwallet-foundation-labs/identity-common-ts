import { IdentityError, parseWithSchema, type validationErrorMessage } from '@owf/identity-common'
import type { z } from 'zod'

export class SchemaMetaError extends IdentityError {}

/**
 * Parse a value with a schema, throwing a {@link SchemaMetaError} that lists the errors when it does not
 * validate. The message escapes and limits the paths and messages, as they can hold the input, see
 * {@link validationErrorMessage}.
 */
export function parseWithSchemaMetaError<Schema extends z.ZodType>(
  schema: Schema,
  value: unknown,
  message: string
): z.output<Schema> {
  const result = parseWithSchema(schema, value)
  if (!result.success) throw new SchemaMetaError(message, { issues: result.issues })
  return result.data
}
