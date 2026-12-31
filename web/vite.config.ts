import { defineConfig } from 'vite';
import preact from '@preact/preset-vite';

export default defineConfig({
  base: './',
  // No SPA fallback: a missing wasm file must answer 404, not index.html.
  appType: 'mpa',
  plugins: [preact()],
  worker: { format: 'es' },
  // Pre-bundle so the first CFG view in dev does not reload the page.
  optimizeDeps: { include: ['elkjs/lib/elk-worker.min.js'] },
  build: {
    target: 'es2022',
    modulePreload: { polyfill: false },
    assetsInlineLimit: 0,
    // The elk layout engine is one large lazy worker chunk.
    chunkSizeWarningLimit: 1700,
  },
});
