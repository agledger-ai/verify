import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['test/**/*.test.ts'],
    // Loaded through Vite rather than natively, so a test that mocks
    // node:crypto (a host whose FIPS provider refuses Ed25519) reaches the
    // verification code too, wherever the package is installed.
    server: { deps: { inline: ['@agledger/verify-core'] } },
  },
});
