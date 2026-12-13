import { z } from 'zod';

// Hand-written select schemas mirroring `./schema`. Keep these in sync when the tables change.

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
