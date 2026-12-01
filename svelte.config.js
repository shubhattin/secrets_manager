import adapter_netlify from '@sveltejs/adapter-netlify';
import adapter_vercel from '@sveltejs/adapter-vercel';
import { vitePreprocess } from '@sveltejs/vite-plugin-svelte';

/** @type {import('@sveltejs/kit').Config} */
const config = {
  // Consult https://kit.svelte.dev/docs/integrations#preprocessors
  // for more information about preprocessors
  preprocess: [vitePreprocess({})],

  kit: {
    adapter:
      process.env.BUILD_MODE === 'vercel'
        ? adapter_vercel({
            // Node.js runtime: better-auth 1.7 imports node:fs/os/path/crypto,
            // which Edge Functions can't bundle
            runtime: 'nodejs22.x',
            regions: ['sin1']
          })
        : adapter_netlify({
            edge: true
          }),
    alias: {
      '~': 'src'
    }
  }
};

export default config;
