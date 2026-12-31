//! Topcoat's own `icon` component writes an inline `style`, which the content
//! security policy blocks. This one doesn't.

use topcoat::{
  Result,
  context::Cx,
  icon::IconData,
  view::{Attributes, View, component, view},
};

/// A decorative icon, `1em` square unless its class sets a size.
#[component]
pub async fn icon(cx: &Cx, data: IconData, #[default] attrs: Attributes) -> Result<impl View> {
  Ok(view! {
    <svg
        viewBox=(data.view_box())
        width="1em"
        height="1em"
        aria-hidden="true"
        focusable="false"
        (attrs)
    >
        (data.into_body())
    </svg>
})
}
