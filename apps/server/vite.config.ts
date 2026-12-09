import { readdirSync } from 'node:fs';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Laravel Rust's `vite(...)` helper reads `public/build/.vite/manifest.json`; the root view asks
// for `resources/js/app.tsx` plus the current page, so every page is its own entry point.
const pages = readdirSync('resources/js/pages')
  .filter((file) => file.endsWith('.tsx'))
  .map((file) => `resources/js/pages/${file}`);

export default defineConfig({
  plugins: [react()],
  base: '/build/',
  publicDir: false,
  build: {
    outDir: 'public/build',
    emptyOutDir: true,
    manifest: true,
    rollupOptions: {
      input: ['resources/js/app.tsx', ...pages],
    },
  },
});
