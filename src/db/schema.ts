import { pgTable, serial, integer, text } from 'drizzle-orm/pg-core';
import { relations } from 'drizzle-orm';

/*
 * Users live in the shared auth server's database (PUBLIC_BETTER_AUTH_URL), so
 * `categories.user_id` holds its user id but cannot carry a cross-database FK.
 */

export const categories = pgTable('categories', {
  id: serial('id').primaryKey(),
  user_id: text('user_id').notNull(), // auth server user id
  description: text('description').notNull()
});

export const items = pgTable('items', {
  id: serial('id').primaryKey(),
  category_id: integer('category_id')
    .notNull()
    .references(() => categories.id, { onDelete: 'cascade' }),
  description_encrypted: text('description_encrypted').notNull(),
  text_encrypted: text('text_encrypted').notNull().default('')
});

// relations

export const categoryRelation = relations(categories, ({ many }) => ({
  items: many(items)
}));

export const itemRelation = relations(items, ({ one }) => ({
  category: one(categories, { fields: [items.category_id], references: [categories.id] })
}));
