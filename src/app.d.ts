// See https://kit.svelte.dev/docs/types#app
// for information about these interfaces
import type { AuthSession } from '$lib/auth.server';

declare global {
  namespace App {
    // interface Error {}
    interface Locals {
      user: AuthSession['user'] | null;
    }
    // interface PageData {}
    // interface PageState {}
    // interface Platform {}
  }
}

export {};
