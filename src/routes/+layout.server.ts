import type { LayoutServerLoad } from './$types';

export const load: LayoutServerLoad = async ({ locals }) => {
  return {
    user_info: locals.user // undefined/null if the user is not authenticated
  };
};
