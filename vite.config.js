// msw intercepts https requests at the socket level, so the first mocked request in a worker creates a TLS context.
// With NODE_USE_SYSTEM_CA set, that loads the system certificate store, which takes about 5 seconds on macOS and times
// out tests. Tests never make real requests, so the workers don't need it; they inherit the environment of this process.
delete process.env.NODE_USE_SYSTEM_CA

export default {
  test: {
    watch: false,
    setupFiles: ['./vitest.setup.ts'],
  },
}
