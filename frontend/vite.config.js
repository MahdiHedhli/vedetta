import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    proxy: {
      '/api': {
        target: 'http://backend:8080',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
  },
  test: {
    environment: 'jsdom',
    setupFiles: './src/test/setup.js',
    restoreMocks: true,
    // Since Vitest 4, restoreMocks only touches vi.spyOn spies. mockReset keeps
    // vi.fn() implementations and queued results from leaking between tests.
    mockReset: true,
    clearMocks: true,
  },
});
