import { betterAuth } from 'better-auth';
import { drizzleAdapter } from 'better-auth/adapters/drizzle';
import { db, redis } from '../db/db';
import * as schema from '../db/schema';
import { env } from '$env/dynamic/private';
import { username } from 'better-auth/plugins';
import { COOKIE_CACHE_TIME_MS } from './cache-time';

const INCREMENT_WITH_TTL_SCRIPT = `
local value = redis.call('INCR', KEYS[1])
if value == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return value
`;

export const auth = betterAuth({
  database: drizzleAdapter(db, {
    provider: 'pg',
    schema: schema
  }),
  emailAndPassword: {
    enabled: true
  },
  plugins: [
    username({
      minUsernameLength: 4,
      maxUsernameLength: 20,
      // the `user` table has no `display_username` column
      displayUsername: false
    })
  ],
  session: {
    cookieCache: {
      enabled: true,
      maxAge: COOKIE_CACHE_TIME_MS / 1000
    }
  },
  secondaryStorage: {
    get: async (key) => {
      const value = (await redis.get(key)) as null | any;
      return value ? JSON.stringify(value) : null;
    },
    set: async (key, value, ttl) => {
      if (ttl)
        await redis.set(key, value, {
          ex: ttl
        });
      else await redis.set(key, value);
    },
    getAndDelete: async (key) => {
      const value = (await redis.getdel(key)) as null | any;
      return value ? JSON.stringify(value) : null;
    },
    increment: async (key, ttl) => {
      // Atomic INCR that sets the TTL only when the key is created
      return await redis.eval<[string], number>(INCREMENT_WITH_TTL_SCRIPT, [key], [String(ttl)]);
    },
    delete: async (key) => {
      await redis.del(key);
    }
  },
  socialProviders: {
    github: {
      clientId: env.GITHUB_CLIENT_ID!,
      clientSecret: env.GITHUB_CLIENT_SECRET!
    },
    google: {
      clientId: env.GOOGLE_CLIENT_ID!,
      clientSecret: env.GOOGLE_CLIENT_SECRET!
    }
  }
});
