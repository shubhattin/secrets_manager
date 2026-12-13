import { defineConfig } from 'drizzle-kit';
import { get_db_url } from './src/db/db_utils';
import dotenv from 'dotenv';

dotenv.config({ path: './.env', quiet: true });

export default defineConfig({
  schema: './src/db/schema.ts',
  out: './src/db/migrations',
  dialect: 'postgresql',
  dbCredentials: {
    url: get_db_url(process.env)
  }
});
