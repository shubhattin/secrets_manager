import { createAuthClient } from 'better-auth/svelte';
import { PUBLIC_BETTER_AUTH_URL } from '$env/static/public';
import { usernameClient } from 'better-auth/client/plugins';

/** Talks directly to the shared auth server; its session cookie is shared across subdomains. */
export const authClient = createAuthClient({
  baseURL: PUBLIC_BETTER_AUTH_URL,
  plugins: [usernameClient()]
});

export const { useSession, signIn, signOut } = authClient;
