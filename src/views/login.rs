//! `/login`. Plain HTML: the social buttons link to `/api/auth/{google,github}`,
//! the form posts to `/api/auth/sign-in`. This password belongs to the account on
//! the auth server and has nothing to do with the passkeys of the boxes.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  router::href,
  view::{View, attributes, component, view},
};

use crate::components::button::{ButtonSize, ButtonVariant, button, button_variants};
use crate::components::door::brand_mark;
use crate::components::header::site_header;
use crate::components::icon::icon;
use crate::components::input::input;
use crate::components::label::label;

/// Official Google "G" (Lucide ships no brand icons).
#[component]
async fn google_icon(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <svg viewBox="0 0 48 48" class="size-4" aria-hidden="true" focusable="false">
        <path
            fill="#EA4335"
            d="M24 9.5c3.54 0 6.71 1.22 9.21 3.6l6.85-6.85C35.9 2.38 30.47 0 24 0 14.62 0 6.51 5.38 2.56 13.22l7.98 6.19C12.43 13.72 17.74 9.5 24 9.5z"
        ></path>
        <path
            fill="#4285F4"
            d="M46.98 24.55c0-1.57-.15-3.09-.38-4.55H24v9.02h12.94c-.58 2.96-2.26 5.48-4.78 7.18l7.73 6c4.51-4.18 7.09-10.36 7.09-17.65z"
        ></path>
        <path
            fill="#FBBC05"
            d="M10.53 28.59c-.48-1.45-.76-2.99-.76-4.59s.27-3.14.76-4.59l-7.98-6.19C.92 16.46 0 20.12 0 24c0 3.88.92 7.54 2.56 10.78l7.97-6.19z"
        ></path>
        <path
            fill="#34A853"
            d="M24 48c6.48 0 11.93-2.13 15.89-5.81l-7.73-6c-2.15 1.45-4.92 2.3-8.16 2.3-6.26 0-11.57-4.22-13.47-9.91l-7.98 6.19C6.51 42.62 14.62 48 24 48z"
        ></path>
    </svg>
})
}

#[component]
async fn github_icon(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <svg
        viewBox="0 0 16 16"
        class="size-4 fill-current"
        aria-hidden="true"
        focusable="false"
    >
        <path
            d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"
        ></path>
    </svg>
})
}

#[component]
pub async fn sign_in(cx: &Cx, error: Option<&str>, email: &str) -> Result<impl View> {
  let social = || {
    topcoat::view::class!(
      button_variants(ButtonVariant::Outline, ButtonSize::Md),
      "h-11 w-full bg-background/60",
    )
  };
  Ok(view! {
    site_header()
    <main id="main" class="vault-backdrop">
        <div class="mx-auto w-full max-w-md px-4 pt-12 pb-20 sm:pt-20">
            <div class="panel anim-up">
                <div class="flex items-start gap-3.5">
                    brand_mark(size: "size-10 shrink-0")
                    <div>
                        <h1 class="font-display text-2xl font-semibold sm:text-3xl">
                            "Sign in"
                        </h1>
                        <p class="mt-1 text-sm text-muted-foreground">
                            "This gets you to your boxes. Each box still needs its own passkey."
                        </p>
                    </div>
                </div>
                <div class="mt-2 grid grid-cols-2 gap-3">
                    <a href=(href!(crate::features::auth::google)) class=(social())>
                        google_icon()
                        "Google"
                    </a>
                    <a href=(href!(crate::features::auth::github)) class=(social())>
                        github_icon()
                        "GitHub"
                    </a>
                </div>
                <div
                    class="flex items-center gap-3 text-xs font-mono tracking-wider text-muted-foreground uppercase"
                >
                    <span class="h-px flex-1 bg-border"></span>
                    "or with a password"
                    <span class="h-px flex-1 bg-border"></span>
                </div>
                <form
                    method="post"
                    action=(href!(crate::features::auth::sign_in))
                    class="flex flex-col gap-4"
                >
                    <div class="flex flex-col gap-1.5">
                        label(attrs: attributes! { for="email" }, "Email or username")
                        input(
                            attrs: attributes! {
                                id="email"
                                name="email"
                                type="text"
                                class="h-11"
                                autocomplete="username"
                                autocapitalize="none"
                                spellcheck="false"
                                required=""
                                value=(email)
                            }
                        )
                    </div>
                    <div class="flex flex-col gap-1.5">
                        label(attrs: attributes! { for="password" }, "Account password")
                        input(
                            attrs: attributes! {
                                id="password"
                                name="password"
                                type="password"
                                class="h-11"
                                autocomplete="current-password"
                                required=""
                            }
                        )
                    </div>
                    if let Some(error) = error {
                        <p class="alert" role="alert">
                            icon(
                                data: iconify_icon!("lucide:circle-alert"),
                                attrs: attributes! { class="size-4 shrink-0" }
                            )
                            <span class="first-letter:uppercase">(error)</span>
                        </p>
                    }
                    button(
                        attrs: attributes! { type="submit" class="mt-1 h-11 w-full" },
                        "Sign in"
                    )
                </form>
            </div>
        </div>
    </main>
})
}
