import tls from 'node:tls'

// The TLS handshake msw emulates for mocked https requests emits sessions that are not valid. Node's fetch reuses them
// for the next connection to the same origin, which leaves an OpenSSL error behind, and on Node 22 and 24 the next
// WebCrypto cipher operation then aborts the process (Assertion failed: errors->Empty()).
// See https://github.com/mswjs/interceptors/issues/892 and https://github.com/nodejs/node/issues/67203
const connect = tls.connect
tls.connect = ((...args: unknown[]) => {
  const [options] = args
  if (typeof options === 'object' && options !== null && 'session' in options) {
    args[0] = { ...options, session: undefined }
  }
  return Reflect.apply(connect, tls, args)
}) as typeof tls.connect
