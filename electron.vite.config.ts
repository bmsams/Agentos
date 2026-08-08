import { resolve } from 'node:path'
import { defineConfig, externalizeDepsPlugin } from 'electron-vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  main: {
    plugins: [externalizeDepsPlugin()],
    build: {
      rollupOptions: {
        input: {
          index: resolve('src/main/index.ts'),
          // The end-to-end harness is built alongside main but is never loaded
          // by it. Keeping it a separate entry means the production entry needs
          // no test-only mode, and the seams the harness uses (a vault
          // override, direct store approval) stay unreachable from the app.
          e2e: resolve('test/e2e/harness.ts'),
          'measure-f5': resolve('test/e2e/measure-f5.ts'),
        },
      },
    },
    resolve: {
      alias: {
        '@shared': resolve('src/shared'),
        '@main': resolve('src/main'),
      },
    },
  },
  preload: {
    plugins: [externalizeDepsPlugin()],
    build: {
      rollupOptions: {
        input: { index: resolve('src/preload/index.ts') },
        // A sandboxed renderer cannot load an ESM preload, and sandbox:true is
        // non-negotiable here (F11). Force CommonJS with a .js extension so the
        // path main/index.ts loads actually exists.
        output: { format: 'cjs', entryFileNames: '[name].js' },
      },
    },
    resolve: {
      alias: { '@shared': resolve('src/shared') },
    },
  },
  renderer: {
    root: resolve('src/renderer'),
    plugins: [react()],
    build: {
      rollupOptions: {
        input: { index: resolve('src/renderer/index.html') },
      },
    },
    resolve: {
      alias: { '@shared': resolve('src/shared') },
    },
  },
})
