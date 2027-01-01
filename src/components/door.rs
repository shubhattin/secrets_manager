//! The deposit-box door: brand mark and the building block of every wall. The
//! moving parts are CSS (`.door-*` in styles.css).

use topcoat::{
  Result,
  context::Cx,
  view::{Child, View, component, view},
};

/// Brand mark: one closed door.
#[component]
pub async fn brand_mark(cx: &Cx, #[default("size-8")] size: &str) -> Result<impl View> {
  Ok(view! {
    <svg viewBox="0 0 64 64" class=(size) aria-hidden="true" focusable="false">
        <rect class="fill-door" x="4" y="4" width="56" height="56" rx="10"></rect>
        <rect
            class="fill-none stroke-door-edge"
            x="10.5"
            y="10.5"
            width="43"
            height="43"
            rx="5"
            stroke-width="3"
        ></rect>
        <path
            class="fill-plate"
            d="M32 19a8.5 8.5 0 0 0-4.6 15.6L25 45.5h14l-2.4-10.9A8.5 8.5 0 0 0 32 19z"
        ></path>
    </svg>
})
}

/// The leaf of a door: a front with an optional number plate, a name and a lock, and a
/// blank back that shows once it has swung open. Goes inside a `.door` element,
/// after whatever is behind it.
#[component]
pub async fn door_leaf(
  cx: &Cx,
  #[default] number: Option<i32>,
  name: &str,
  #[default] child: Child<'_>,
) -> Result<impl View> {
  Ok(view! {
    <span class="door-leaf">
        <span class="door-front">
            if let Some(number) = number {
                <span class="door-plate">(number)</span>
            }
            <span class="door-name">(name)</span>
            <span class="door-foot">
                (child)
                <span class="door-lock" aria-hidden="true"></span>
            </span>
        </span>
        <span class="door-back" aria-hidden="true"></span>
    </span>
})
}
