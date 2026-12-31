use topcoat::{
  Result,
  context::Cx,
  view::{Attributes, Child, Class, StaticClass, View, class, component, view},
};

/// The visual style of a [`button`].
///
/// [`Default`] is `ButtonVariant::Primary`, used when no variant is given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ButtonVariant {
  /// The primary-filled button for the main action.
  #[default]
  Primary,
  /// A muted, tinted fill for secondary actions.
  Secondary,
  /// A hairline-bordered button on the page background.
  Outline,
  /// No fill until hovered, for toolbars and inline actions.
  Ghost,
  /// A destructive-filled button for actions such as deleting data.
  Destructive,
}

impl ButtonVariant {
  /// Classes for the button variant and its interaction states.
  ///
  /// Each variant sets its own border color. Keep border colors out of the shared
  /// base to avoid conflicting classes.
  fn classes(self) -> StaticClass {
    match self {
      Self::Primary => class!(
        "border-primary/80 bg-primary text-primary-foreground",
        "shadow-[inset_0_1px_0_rgb(255_255_255/0.24),0_2px_8px_-2px_rgb(0_0_0/0.32)]",
        "hover:brightness-105 active:brightness-95",
      ),
      Self::Secondary => class!(
        "border-border/60 bg-foreground/6 text-foreground shadow-xs",
        "hover:bg-foreground/10 active:bg-foreground/14",
      ),
      Self::Outline => class!(
        "border-border bg-card/55 text-foreground shadow-xs",
        "hover:border-foreground/22 hover:bg-foreground/6 active:bg-foreground/10",
      ),
      Self::Ghost => {
        class!("border-transparent text-foreground hover:bg-foreground/6 active:bg-foreground/10",)
      }
      Self::Destructive => class!(
        "border-destructive/80 bg-destructive text-destructive-foreground shadow-xs",
        "hover:brightness-105 active:brightness-95",
      ),
    }
  }
}

/// The size of a [`button`].
///
/// [`Default`] is `ButtonSize::Md`, used when no size is given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ButtonSize {
  /// A compact button.
  Sm,
  /// The standard button size.
  #[default]
  Md,
  /// A prominent button.
  Lg,
  /// A square button sized for a single icon.
  Icon,
}

impl ButtonSize {
  /// Classes for the button dimensions. Text size stays the same across sizes.
  fn classes(self) -> StaticClass {
    match self {
      Self::Sm => class!("h-8 gap-1.5 rounded-md px-3"),
      Self::Md => class!("h-9 gap-2 rounded-lg px-4"),
      Self::Lg => class!("h-10 gap-2 rounded-lg px-5"),
      Self::Icon => class!("size-9 rounded-lg"),
    }
  }
}

/// Classes shared by button variants and sizes. A border reserves the same space in
/// every variant.
const BASE: StaticClass = class!(
  "inline-flex shrink-0 cursor-pointer items-center justify-center border",
  "text-sm font-medium whitespace-nowrap transition-[color,background-color,border-color,box-shadow,transform,filter] duration-150 outline-none select-none",
  "active:scale-[0.985]",
  "focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/45",
  "disabled:pointer-events-none disabled:opacity-50",
);

/// Builds the full class list for a button of the given `variant` and `size`.
///
/// Use it to give button styling to an element that is not a `<button>`, such
/// as a link styled as a button:
///
/// ```ignore
/// view! {
///     <a href="/login" class=(button_variants(ButtonVariant::Outline, ButtonSize::Md))>
///         "Sign in"
///     </a>
/// }
/// ```
#[must_use]
pub fn button_variants(
  variant: ButtonVariant,
  size: ButtonSize,
) -> Class<(StaticClass, StaticClass, StaticClass)> {
  class!(BASE, variant.classes(), size.classes())
}

/// A styled button.
///
/// `variant` defaults to `Primary` and `size` to `Md`. Pass the content as children.
/// `attrs` are forwarded to the `<button>`, with extra classes added to its classes.
/// Use [`button_variants`] to apply the same styling to another element.
///
/// ```ignore
/// view! {
///     button(
///         variant: ButtonVariant::Destructive,
///         attrs: attributes! { type="submit" },
///         "Delete"
///     )
/// }
/// ```
#[component]
pub async fn button(
  cx: &Cx,
  #[default] variant: ButtonVariant,
  #[default] size: ButtonSize,
  #[default] mut attrs: Attributes,
  #[default] child: Child<'_>,
) -> Result<impl View> {
  Ok(view! {
    <button
        class=(class!(BASE, variant.classes(), size.classes(), attrs.remove("class")))
        (attrs)
    >
        (child)
    </button>
})
}
