import { defineConfig } from 'vite';

export default defineConfig({
  build: {
    target: 'es2023',
    modulePreload: { polyfill: false },
    // The panel's CSP allows no inline or data: scripts and styles.
    assetsInlineLimit: 0,
  },
  server: {
    // `bun run dev` against a daemon on this machine.
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8053',
        changeOrigin: true,
        headers: { origin: 'http://127.0.0.1:8053' },
      },
    },
  },
});
