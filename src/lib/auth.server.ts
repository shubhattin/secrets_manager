import { PUBLIC_BETTER_AUTH_URL } from '$env/static/public';
import type { authClient } from './auth-client';

export type AuthSession = typeof authClient.$Infer.Session;

/** Resolve the session by forwarding the request's `Cookie` header to the auth server. */
export async function getSessionFromCookie(cookie: string | null): Promise<AuthSession | null> {
  if (!cookie) return null;
  try {
    const res = await fetch(`${PUBLIC_BETTER_AUTH_URL}/api/auth/get-session`, {
      headers: { Cookie: cookie }
    });
    if (!res.ok) return null;
    const session = (await res.json()) as AuthSession | null;
    return session?.user?.id ? session : null;
  } catch {
    return null;
  }
}
