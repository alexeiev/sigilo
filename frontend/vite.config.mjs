import {fileURLToPath} from 'node:url';
import {defineConfig} from 'vite';

export default defineConfig({
  build: {
    rolldownOptions: {
      input: {
        index: fileURLToPath(new URL('index.html', import.meta.url)),
        recipient: fileURLToPath(new URL('s.html', import.meta.url)),
      },
    },
  },
});
