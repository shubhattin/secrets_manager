//! Top bar: brand, theme switch, and the account menu or a sign-in link.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  router::{href, request::original_uri},
  view::{View, attributes, component, element_id, view},
};

use super::button::{ButtonSize, ButtonVariant, button, button_variants};
use super::door::brand_mark;
use super::floating::FloatingAlign;
use super::icon::icon;
use super::popover::{popover, popover_content, popover_trigger};
use crate::features::auth::User;
use crate::features::theme::{Theme, theme};

/// Initials for an avatar (`Asha Rao` → `AR`).
fn initials(name: &str) -> String {
  let letters: String = name
    .split_whitespace()
    .filter_map(|w| w.chars().next())
    .take(2)
    .collect();
  if letters.is_empty() {
    "?".to_owned()
  } else {
    letters.to_uppercase()
  }
}

/// Light / dark / system. A plain form; the browser code applies it without a
/// reload, so an open box stays open.
#[component]
pub async fn theme_switch(cx: &Cx) -> Result<impl View> {
  let current = theme(cx);
  let uri = original_uri(cx);
  let return_to = uri
    .path_and_query()
    .map_or_else(|| "/".to_owned(), ToString::to_string);
  Ok(view! {
    <form
        method="post"
        action=(href!(crate::features::theme::set_theme))
        data-submit="theme"
        class="flex items-center rounded-lg border border-border/90 bg-card/65 p-0.5 shadow-xs"
        role="group"
        aria-label="Theme"
    >
        <input type="hidden" name="return_to" value=(&return_to)>
        for option in Theme::ALL {
            <button
                type="submit"
                name="theme"
                value=(option.slug())
                title=(option.label())
                aria-label=(option.label())
                aria-pressed=(if option == current { "true" } else { "false" })
                class="inline-flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/50 aria-pressed:bg-foreground/10 aria-pressed:text-foreground aria-pressed:shadow-xs"
            >
                match option {
                    Theme::System => {
                        icon(
                            data: iconify_icon!("lucide:monitor"),
                            attrs: attributes! { class="size-3.5" }
                        )
                    }
                    Theme::Light => {
                        icon(
                            data: iconify_icon!("lucide:sun"),
                            attrs: attributes! { class="size-3.5" }
                        )
                    }
                    Theme::Dark => {
                        icon(
                            data: iconify_icon!("lucide:moon"),
                            attrs: attributes! { class="size-3.5" }
                        )
                    }
                }
            </button>
        }
    </form>
})
}

#[component]
pub async fn site_header(cx: &Cx, #[default] user: Option<&User>) -> Result<impl View> {
  let account = element_id(cx);
  let home = if user.is_some() { "/vault" } else { "/" };
  Ok(view! {
    <header class="site-header">
        <div class="mx-auto flex h-16 max-w-6xl items-center gap-3 px-4 sm:px-6">
            <a
                href=(home)
                if user.is_some() {
                    data-nav=""
                }
                class="brand-link"
            >
                brand_mark()
                <span class="font-display text-lg font-semibold tracking-tight">
                    "Secrets"
                </span>
            </a>
            <div class="flex-1"></div>
            theme_switch()
            if let Some(user) = user {
                popover(
                    popover_trigger(
                        target: &account,
                        attrs: attributes! {
                            aria-label="Account"
                            class="inline-flex size-9 items-center justify-center rounded-full bg-primary text-xs font-semibold text-primary-foreground shadow-xs transition-transform outline-none hover:scale-105 focus-visible:ring-[3px] focus-visible:ring-ring/50"
                        },
                        (initials(&user.name))
                    )
                    popover_content(
                        id: &account,
                        align: FloatingAlign::End,
                        attrs: attributes! { class="[&]:w-64" },
                        <div class="flex flex-col gap-4">
                            <div class="min-w-0">
                                <p class="truncate font-medium">(&user.name)</p>
                                <p class="truncate text-sm text-muted-foreground">
                                    (&user.email)
                                </p>
                            </div>
                            <form
                                method="post"
                                action=(href!(crate::features::auth::sign_out))
                            >
                                button(
                                    variant: ButtonVariant::Outline,
                                    attrs: attributes! { type="submit" class="w-full" },
                                    icon(
                                        data: iconify_icon!("lucide:log-out"),
                                        attrs: attributes! { class="size-4" }
                                    )
                                    "Sign out"
                                )
                            </form>
                        </div>
                    )
                )
            } else {
                <a
                    href="/login"
                    class=(button_variants(ButtonVariant::Primary, ButtonSize::Md))
                >
                    "Sign in"
                </a>
            }
        </div>
    </header>
})
}

#[cfg(test)]
mod tests {
  use super::initials;

  #[test]
  fn initials_from_names() {
    assert_eq!(initials("asha rao kulkarni"), "AR");
    assert_eq!(initials("  "), "?");
  }
}
