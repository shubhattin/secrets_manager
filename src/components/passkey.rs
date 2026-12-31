//! Passkey inputs. They have no `name`, so no form can ever send one to the
//! server, even if the browser code fails to load.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  view::{View, attributes, component, view},
};

use super::icon::icon;
use super::input::input;
use super::label::label;

#[component]
pub async fn passkey_field(
  cx: &Cx,
  id: &str,
  title: &str,
  /// Shows how hard the passkey is to guess, for choosing a new one.
  #[default]
  rated: bool,
) -> Result<impl View> {
  let meter = format!("{id}-meter");
  Ok(view! {
    <div class="flex flex-col gap-1.5">
        label(attrs: attributes! { for=(id) }, (title))
        <div class="relative">
            input(
                attrs: attributes! {
                    id=(id)
                    type="password"
                    class="h-11 pr-11 font-mono"
                    autocomplete="off"
                    autocapitalize="none"
                    spellcheck="false"
                    data-1p-ignore=""
                    data-lpignore="true"
                    data-passkey=""
                    if rated {
                        data-meter=(&meter)
                        aria-describedby=(&meter)
                    }
                }
            )
            <button
                type="button"
                data-act="peek"
                aria-label="Show passkey"
                aria-pressed="false"
                class="icon-button absolute top-1 right-1"
            >
                icon(
                    data: iconify_icon!("lucide:eye"),
                    attrs: attributes! { class="size-4" }
                )
            </button>
        </div>
        if rated {
            <div id=(&meter) class="strength-wrap" data-strength="">
                <div class="strength-bars" aria-hidden="true">
                    <span class="strength-seg"></span>
                    <span class="strength-seg"></span>
                    <span class="strength-seg"></span>
                </div>
                <p data-meter-text="" class="min-h-5 text-xs text-muted-foreground"></p>
            </div>
        }
    </div>
})
}
