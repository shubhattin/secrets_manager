//! Native modal dialogs: the browser traps focus, closes them on Escape and draws
//! the backdrop. They open from a button with [`opens`] (or from
//! `crates/vault-web`) and need no script of their own.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  view::{Attributes, Child, View, attributes, component, view},
};

use super::button::{ButtonVariant, button};
use super::icon::icon;

/// Attributes for a button that opens the [`modal`] with this id.
pub fn opens(cx: &Cx, id: &str) -> Attributes {
  attributes! { type="button" command="show-modal" commandfor=(id.to_owned()) }
}

#[component]
pub async fn modal(
  cx: &Cx,
  id: &str,
  title: &str,
  /// Room for a list, such as the export's boxes.
  #[default]
  wide: bool,
  #[default] child: Child<'_>,
) -> Result<impl View> {
  let title_id = format!("{id}-title");
  let class = if wide { "modal modal-wide" } else { "modal" };
  Ok(view! {
    <dialog id=(id) class=(class) aria-labelledby=(&title_id) closedby="any">
        <div class="flex items-start justify-between gap-4">
            <h2 id=(&title_id) class="font-display text-xl">(title)</h2>
            <button
                type="button"
                command="close"
                commandfor=(id)
                aria-label="Close"
                class="icon-button -mt-1 -mr-1"
            >
                icon(
                    data: iconify_icon!("lucide:x"),
                    attrs: attributes! { class="size-4" }
                )
            </button>
        </div>
        (child)
    </dialog>
})
}

/// The Cancel button of a [`modal`].
#[component]
pub async fn modal_cancel(cx: &Cx, id: &str) -> Result<impl View> {
  Ok(view! {
    button(
        variant: ButtonVariant::Ghost,
        attrs: attributes! { type="button" command="close" commandfor=(id) },
        "Cancel"
    )
})
}
