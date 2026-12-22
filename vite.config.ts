import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'matsui-line-python-kit.zip', prefix: 'matsui-line-python-kit' }),
  ],
  base: '/crypto-lab-matsui-line/',
  // The shared Challenge panel uses top-level await and class fields.
  build: { target: 'es2022' },
  test: {
    // Keep the Playwright accessibility specs out of the Vitest run — they are
    // driven by `npm run test:a11y`, not by the unit suite.
    include: ['src/**/*.test.ts'],
  },
});
