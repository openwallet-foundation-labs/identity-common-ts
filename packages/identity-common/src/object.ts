/** A copy of `object` without the properties whose value is `undefined`, e.g. to spread it over defaults. */
export const omitUndefined = <T extends object>(object: T): Partial<T> =>
  Object.fromEntries(Object.entries(object).filter(([, value]) => value !== undefined)) as Partial<T>
