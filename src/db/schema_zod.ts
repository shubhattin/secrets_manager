import { z } from 'zod';

// Hand-written select schemas mirroring `./schema` and `./auth-schema`.
// Keep these in sync when the tables change.

export const UserSchemaZod = z.object({
  id: z.string(),
  name: z.string(),
  email: z.string(),
  emailVerified: z.boolean(),
  image: z.string().nullable(),
  createdAt: z.coerce.date(),
  updatedAt: z.coerce.date(),
  username: z.string().nullable()
});

export const AccountSchemaZod = z.object({
  id: z.string(),
  accountId: z.string(),
  providerId: z.string(),
  userId: z.string(),
  accessToken: z.string().nullable(),
  refreshToken: z.string().nullable(),
  idToken: z.string().nullable(),
  accessTokenExpiresAt: z.coerce.date().nullable(),
  refreshTokenExpiresAt: z.coerce.date().nullable(),
  scope: z.string().nullable(),
  password: z.string().nullable(),
  createdAt: z.coerce.date(),
  updatedAt: z.coerce.date()
});

export const CategoriesSchemaZod = z.object({
  id: z.number().int(),
  user_id: z.string(),
  description: z.string()
});

export const ItemsSchemaZod = z.object({
  id: z.number().int(),
  category_id: z.number().int(),
  description_encrypted: z.string(),
  text_encrypted: z.string()
});
