// Inertia entry point. Pages are pure views over the generated `contracts.d.ts` props, so a
// Round-2 UI can replace any file in `pages/` without touching the Rust handlers.
import { createInertiaApp } from '@inertiajs/react';
import { createRoot } from 'react-dom/client';
import type { ComponentType } from 'react';
import { BRAND } from './brand';
import '../css/app.css';

const pages = import.meta.glob<{ default: ComponentType }>('./pages/*.tsx', { eager: true });

void createInertiaApp({
  title: (title) => (title ? `${title} · ${BRAND.displayName}` : BRAND.displayName),
  resolve: (name) => {
    const page = pages[`./pages/${name}.tsx`];
    if (!page) throw new Error(`Unknown page ${name}`);
    return page;
  },
  setup({ el, App, props }) {
    createRoot(el).render(<App {...props} />);
  },
});
