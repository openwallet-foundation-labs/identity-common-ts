export enum KeyType {
  Okp = 1,
  Ec = 2,
  Oct = 4,
  /** RFC 9964 § 3: Algorithm Key Pair, a key whose format is specified by its `alg`. */
  Akp = 7,
  Reserved = 0,
}
