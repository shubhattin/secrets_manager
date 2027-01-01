//! `/vault` and `/vault/{box_id}`.
//!
//! The box page carries the encrypted items in `data-items`, and what belongs to them
//! (`data-key-envelope`, `data-created-ms`, `data-updated-ms`). `crates/vault-web`
//! decrypts them, switches `#box`'s `data-state` (`locked`, `new`, `open`; the
//! `.when-*` classes show the matching parts) and fills copies of the
//! `<template>`s here, so all markup stays in this file. It finds things by the
//! ids and `data-*` attributes below: keep both sides in step.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  router::href,
  view::{View, attributes, component, view},
};
use vault_core::text::BOX_NAME_MAX;

use crate::components::button::{ButtonSize, ButtonVariant, button};
use crate::components::door::door_leaf;
use crate::components::floating::{FloatingAlign, FloatingAnchor, FloatingSide, floating_variants};
use crate::components::header::site_header;
use crate::components::icon::icon;
use crate::components::input::input;
use crate::components::label::label;
use crate::components::modal::{modal, modal_cancel, opens};
use crate::components::passkey::passkey_field;
use crate::components::popover::{popover, popover_content, popover_trigger};
use crate::features::auth::User;
use crate::features::boxes::{self, BoxContents, BoxSummary, box_id};

fn count_label(items: u64) -> String {
  match items {
    0 => "Empty".to_owned(),
    1 => "1 item".to_owned(),
    n => format!("{n} items"),
  }
}

#[component]
async fn alert(cx: &Cx, text: Option<&str>) -> Result<impl View> {
  Ok(view! {
    if let Some(text) = text {
        <p class="alert mb-6" role="alert">
            icon(
                data: iconify_icon!("lucide:circle-alert"),
                attrs: attributes! { class="size-4 shrink-0" }
            )
            (text)
        </p>
    }
})
}

/// Shown if the browser code can't run (no scripts, or it failed to load).
#[component]
async fn needs_browser_code(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <noscript>
        <p class="alert mb-6">"Boxes can only be opened with JavaScript turned on."</p>
    </noscript>
    <p class="alert when-wasm-failed mb-6">
        "The part that opens boxes didn't load. Check your connection and reload the page."
    </p>
})
}

#[component]
async fn name_field(cx: &Cx, id: &str, #[default] value: &str) -> Result<impl View> {
  Ok(view! {
    <div class="flex flex-col gap-1.5">
        label(attrs: attributes! { for=(id) }, "Name")
        input(
            attrs: attributes! {
                id=(id)
                name="name"
                class="h-11"
                required=""
                maxlength=(BOX_NAME_MAX)
                autocomplete="off"
                value=(value)
            }
        )
        <p class="text-sm text-muted-foreground">
            "The name isn't encrypted. Only what's inside the box is."
        </p>
    </div>
})
}

#[component]
async fn new_box_dialog(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    modal(
        id: "new-box",
        title: "New box",
        <form
            method="post"
            action=(href!(boxes::create))
            data-submit="in-place"
            class="mt-5 flex flex-col gap-6"
        >
            name_field(id: "new-box-name")
            <div class="flex justify-end gap-2">
                modal_cancel(id: "new-box")
                button(attrs: attributes! { type="submit" }, "Create box")
            </div>
        </form>
    )
})
}

/// `/vault`: all boxes.
#[component]
pub async fn wall_page(
  cx: &Cx,
  user: &User,
  boxes: &[BoxSummary],
  error: Option<&str>,
) -> Result<impl View> {
  Ok(view! {
    site_header(user: Some(user))
    <main id="main" class="mx-auto max-w-6xl px-4 pt-10 pb-24 sm:px-6">
        alert(text: error)
        <div class="flex flex-wrap items-center gap-3">
            <div class="flex flex-1 items-baseline gap-3 max-sm:basis-full">
                <h1 class="font-display text-3xl font-semibold">"Your boxes"</h1>
                if !boxes.is_empty() {
                    <span class="chassis-pill">(format!("{}", boxes.len()))</span>
                }
            </div>
            if boxes.len() > 6 {
                input(
                    attrs: attributes! {
                        type="search"
                        class="h-10 max-sm:order-last sm:w-56"
                        placeholder="Find a box"
                        aria-label="Find a box"
                        autocomplete="off"
                        data-filter="boxes"
                    }
                )
            }
            if boxes.len() > 1 {
                <select
                    aria-label="Sort boxes"
                    data-sort="boxes"
                    class="select-field h-10 max-sm:min-w-0 max-sm:flex-1"
                >
                    <option value="name">"Name (A–Z)"</option>
                    <option value="updated">"Recently updated"</option>
                    <option value="created">"Newest created"</option>
                </select>
            }
            if !boxes.is_empty() {
                button(
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Lg,
                    attrs: attributes! {
                        type="button"
                        data-act="export-open"
                        data-wasm=""
                        disabled=""
                        title="Download every box as one encrypted zip"
                        aria-label="Export"
                        class="max-sm:px-3"
                    },
                    icon(
                        data: iconify_icon!("lucide:archive"),
                        attrs: attributes! { class="size-4" }
                    )
                    <span class="max-sm:sr-only">"Export"</span>
                )
                button(
                    size: ButtonSize::Lg,
                    attrs: opens(cx, "new-box"),
                    icon(
                        data: iconify_icon!("lucide:plus"),
                        attrs: attributes! { class="size-4" }
                    )
                    "New box"
                )
            }
        </div>
        if boxes.is_empty() {
            <div
                class="panel anim-up mt-10 items-start border-dashed px-6 py-12 sm:px-10"
            >
                <div class="spec-icon">
                    icon(
                        data: iconify_icon!("lucide:lock"),
                        attrs: attributes! { class="size-5" }
                    )
                </div>
                <div>
                    <h2 class="font-display text-2xl font-semibold">
                        "Your vault is empty"
                    </h2>
                    <p class="mt-2 max-w-[52ch] text-muted-foreground">
                        "Make a box for one kind of thing, such as bank details or server logins. You choose its passkey when you put the first item in."
                    </p>
                </div>
                button(
                    size: ButtonSize::Lg,
                    attrs: opens(cx, "new-box"),
                    icon(
                        data: iconify_icon!("lucide:plus"),
                        attrs: attributes! { class="size-4" }
                    )
                    "Make your first box"
                )
            </div>
        } else {
            <ul id="wall" class="wall wall-large mt-8">
                for b in boxes {
                    <li
                        data-name=(&b.name)
                        if let Some(ms) = b.created_at {
                            data-created-ms=(ms)
                        }
                        if let Some(ms) = b.updated_at {
                            data-updated-ms=(ms)
                        }
                    >
                        <a
                            href=(format!("/vault/{}", b.id))
                            class="door"
                            data-nav=""
                            title=(&b.name)
                        >
                            <span class="door-inside"></span>
                            door_leaf(
                                name: &b.name,
                                <span class="door-meta">
                                    <span class="door-count">(count_label(b.items))</span>
                                    if let Some(ms) = b.updated_at {
                                        <span class="door-time" data-ts-ms=(ms)></span>
                                    }
                                </span>
                            )
                        </a>
                    </li>
                }
            </ul>
            <p id="wall-empty" class="mt-8 text-muted-foreground" hidden="">
                "No box has that in its name."
            </p>
        }
        new_box_dialog()
        if !boxes.is_empty() {
            export_dialog(boxes: boxes)
        }
    </main>
})
}

/// Every box, as `crates/vault-web/src/export.rs` works through them: each row's
/// `data-state` is `loading`, `trying`, `locked`, `ready`, `skipped`, `missing`,
/// `empty` or `failed`, and the classes below show what fits.
#[component]
async fn export_dialog(cx: &Cx, boxes: &[BoxSummary]) -> Result<impl View> {
  Ok(view! {
    modal(
        id: "export",
        title: "Export your vault",
        wide: true,
        <p class="mt-1.5 text-sm text-pretty text-muted-foreground">
            "One zip with every box, still encrypted. Each box opens with its own passkey at "
            <span class="font-medium text-foreground">
                "hash.shubhattin.in/encrypt"
            </span>
            ", so you can read it without this app."
        </p>
        <ul class="export-list" role="list">
            for b in boxes {
                <li
                    class="export-row"
                    data-export-box=(b.id)
                    data-name=(&b.name)
                    data-state="loading"
                >
                    <div class="flex items-center gap-3">
                        <span class="export-mark" aria-hidden="true">
                            <span class="mark-spin"></span>
                            icon(
                                data: iconify_icon!("lucide:check"),
                                attrs: attributes! { class="mark-ready" }
                            )
                            icon(
                                data: iconify_icon!("lucide:lock-keyhole"),
                                attrs: attributes! { class="mark-locked" }
                            )
                            icon(
                                data: iconify_icon!("lucide:minus"),
                                attrs: attributes! { class="mark-idle" }
                            )
                            icon(
                                data: iconify_icon!("lucide:triangle-alert"),
                                attrs: attributes! { class="mark-failed" }
                            )
                        </span>
                        <div class="min-w-0 flex-1">
                            <p class="truncate text-sm font-medium">(&b.name)</p>
                            <p class="text-xs text-muted-foreground">
                                <span data-status="" class="export-status">
                                    "Reading…"
                                </span>
                                <span class="export-count">
                                    <span class="opacity-60">" · "</span>
                                    (count_label(b.items))
                                </span>
                            </p>
                        </div>
                        <button
                            type="button"
                            data-act="export-skip"
                            class="export-action"
                            aria-label=(format!("Skip {}", b.name))
                        >
                            "Skip"
                        </button>
                        <button
                            type="button"
                            data-act="export-include"
                            class="export-action"
                            aria-label=(format!("Include {}", b.name))
                        >
                            "Include"
                        </button>
                        <button
                            type="button"
                            data-act="export-retry"
                            class="export-action"
                            aria-label=(format!("Try again: {}", b.name))
                        >
                            "Try again"
                        </button>
                    </div>
                    <p data-note="" class="export-note" hidden=""></p>
                    <div class="export-unlock">
                        <form data-submit="export-passkey" class="min-h-0">
                            <div class="flex gap-2 pt-2.5 pl-10">
                                input(
                                    attrs: attributes! {
                                        type="password"
                                        class="h-9 font-mono"
                                        placeholder="Passkey"
                                        aria-label=(format!("Passkey for {}", b.name))
                                        autocomplete="off"
                                        autocapitalize="none"
                                        spellcheck="false"
                                        data-1p-ignore=""
                                        data-lpignore="true"
                                        data-passkey=""
                                    }
                                )
                                button(
                                    variant: ButtonVariant::Secondary,
                                    attrs: attributes! { type="submit" class="shrink-0" },
                                    "Open"
                                )
                            </div>
                            <p
                                data-error=""
                                class="export-refused"
                                role="alert"
                                hidden=""
                            ></p>
                        </form>
                    </div>
                </li>
            }
        </ul>
        <details class="export-details">
            <summary>
                icon(
                    data: iconify_icon!("lucide:chevron-right"),
                    attrs: attributes! { class="export-details-chevron" }
                )
                "What's in the zip"
            </summary>
            <dl class="export-contents">
                <dt>"README.txt"</dt>
                <dd>"What's inside, and how to open each part."</dd>
                <dt>"boxes/"</dt>
                <dd>
                    "One file per box, sealed with that box's passkey. Paste it into the Encrypt page's Decrypt tab."
                </dd>
                <dt>"raw/vault.json"</dt>
                <dd>
                    "Every box that could be read, exactly as stored and still encrypted, skipped ones included."
                </dd>
                <dt>"raw/decrypt.py"</dt>
                <dd>
                    "Opens either of them on your computer, with no website at all."
                </dd>
            </dl>
        </details>
        <p class="export-safety">
            icon(
                data: iconify_icon!("lucide:shield-check"),
                attrs: attributes! { class="size-4 shrink-0" }
            )
            <span>
                "Items leave this tab only encrypted. Box names, item counts and dates stay readable, as on the server. Anyone who gets the zip can try passkeys offline, so it's only as safe as your weakest one."
            </span>
        </p>
        <p data-export-error="" class="alert mt-4" role="alert" hidden=""></p>
        <div class="mt-5 flex flex-wrap items-center justify-end gap-x-3 gap-y-3">
            <p
                data-export-summary=""
                class="mr-auto min-w-0 text-sm text-muted-foreground"
                aria-live="polite"
            >
                "Opening your boxes…"
            </p>
            <div class="flex gap-2">
                modal_cancel(id: "export")
                button(
                    attrs: attributes! {
                        type="button"
                        data-act="export-download"
                        class="export-download"
                        disabled=""
                    },
                    icon(
                        data: iconify_icon!("lucide:download"),
                        attrs: attributes! { class="size-4" }
                    )
                    "Download zip"
                )
            </div>
        </div>
    )
})
}

/// `/vault/{box_id}`: one box, with the others beside it.
#[component]
pub async fn box_page(
  cx: &Cx,
  user: &User,
  boxes: &[BoxSummary],
  id: i32,
  contents: &BoxContents,
  error: Option<&str>,
) -> Result<impl View> {
  let name = boxes
    .iter()
    .find(|b| b.id == id)
    .map_or("", |b| b.name.as_str());
  let items = &contents.items;
  let json = serde_json::to_string(items)?;
  let state = if items.is_empty() && contents.key_envelope.is_none() {
    "new"
  } else {
    "locked"
  };
  Ok(view! {
    site_header(user: Some(user))
    <main
        id="main"
        class="mx-auto grid max-w-6xl gap-10 px-4 pt-6 pb-24 sm:px-6 lg:grid-cols-[15rem_1fr] lg:pt-10"
    >
        <nav aria-label="Boxes" class="max-lg:contents">
            <a href="/vault" data-nav="" class="back-link">
                icon(
                    data: iconify_icon!("lucide:arrow-left"),
                    attrs: attributes! { class="size-4" }
                )
                "All boxes"
            </a>
            <ul
                class="mt-4 hidden max-h-[70svh] flex-col gap-0.5 overflow-y-auto lg:flex"
            >
                for b in boxes {
                    <li>
                        <a
                            href=(format!("/vault/{}", b.id))
                            data-nav=""
                            class="rail-link"
                            if b.id == id {
                                aria-current="page"
                            }
                        >
                            <span class="min-w-0 flex-1 truncate">(&b.name)</span>
                            <span class="rail-count">(b.items)</span>
                        </a>
                    </li>
                }
            </ul>
        </nav>
        <section
            id="box"
            data-box-id=(id)
            data-box-name=(name)
            if let Some(envelope) = &contents.key_envelope {
                data-key-envelope=(envelope)
            }
            if let Some(ms) = contents.created_at {
                data-created-ms=(ms)
            }
            if let Some(ms) = contents.updated_at {
                data-updated-ms=(ms)
            }
            data-items=(json)
            data-state=(state)
            class="min-w-0 max-lg:-mt-6"
        >
            alert(text: error)
            box_header(id: id, name: name)
            needs_browser_code()
            <div class="when-locked">locked_panel()</div>
            <div class="when-new">new_panel()</div>
            <div class="when-open">open_panel()</div>
            box_dialogs(id: id, name: name, items: items.len())
        </section>
        templates()
    </main>
})
}

#[component]
async fn box_header(cx: &Cx, id: i32, name: &str) -> Result<impl View> {
  let menu = "box-menu";
  let info = "box-info";
  let weak_tip = "weak-passkey-tip";
  let item = "menu-item";
  Ok(view! {
    <div class="mb-8 flex items-start gap-3">
        <h1 class="min-w-0 flex-1 font-display text-2xl break-words sm:text-3xl">
            (name)
        </h1>
        <div class="flex shrink-0 items-center gap-1.5">
            <span id="weak-passkey" hidden="">
                popover(
                    popover_trigger(
                        target: weak_tip,
                        attrs: attributes! {
                            aria-label="Weak passkey warning"
                            class="icon-button tip-trigger text-warn"
                            data-tip="Weak passkey — use “Change passkey” in the menu for a stronger one."
                        },
                        icon(
                            data: iconify_icon!("lucide:triangle-alert"),
                            attrs: attributes! { class="size-4" }
                        )
                    )
                    popover_content(
                        id: weak_tip,
                        align: FloatingAlign::End,
                        attrs: attributes! { class="[&]:w-64 [&]:p-3" },
                        <p class="text-xs leading-relaxed text-muted-foreground">
                            <span class="font-medium text-foreground">
                                "Weak passkey. "
                            </span>
                            "Use “Change passkey” in the box menu for a stronger one."
                        </p>
                    )
                )
            </span>
            popover(
                popover_trigger(
                    target: info,
                    attrs: attributes! {
                        aria-label="Box info"
                        title="Box info"
                        class="icon-button"
                    },
                    icon(
                        data: iconify_icon!("lucide:info"),
                        attrs: attributes! { class="size-4" }
                    )
                )
                popover_content(
                    id: info,
                    align: FloatingAlign::End,
                    attrs: attributes! { class="[&]:w-72 [&]:p-4" },
                    <h2
                        class="text-xs font-semibold tracking-wide text-muted-foreground uppercase"
                    >
                        "Box details"
                    </h2>
                    <dl class="info-list mt-3">
                        <div class="info-row">
                            <dt>"Box ID"</dt>
                            <dd class="font-mono">(format!("#{id}"))</dd>
                        </div>
                        <div class="info-row">
                            <dt>"Items"</dt>
                            <dd data-info-items="">"—"</dd>
                        </div>
                        <div class="info-row">
                            <dt>"Encryption"</dt>
                            <dd>
                                <span>"Argon2id + XChaCha20-Poly1305"</span>
                                <span
                                    data-info-kdf=""
                                    class="block font-mono text-[0.7rem] text-muted-foreground"
                                ></span>
                            </dd>
                        </div>
                        <div class="info-row">
                            <dt>"Created"</dt>
                            <dd data-info-created="">"Not recorded"</dd>
                        </div>
                        <div class="info-row">
                            <dt>"Modified"</dt>
                            <dd data-info-updated="">"Not recorded"</dd>
                        </div>
                    </dl>
                )
            )
            <span class="when-open">
                button(
                    variant: ButtonVariant::Outline,
                    attrs: attributes! { type="button" data-act="lock" },
                    icon(
                        data: iconify_icon!("lucide:lock"),
                        attrs: attributes! { class="size-4" }
                    )
                    "Lock"
                )
            </span>
            popover(
                popover_trigger(
                    target: menu,
                    attrs: attributes! { aria-label="Box options" class="icon-button" },
                    icon(
                        data: iconify_icon!("lucide:ellipsis-vertical"),
                        attrs: attributes! { class="size-4" }
                    )
                )
                popover_content(
                    id: menu,
                    align: FloatingAlign::End,
                    attrs: attributes! { class="[&]:w-56 [&]:p-1" },
                    <button class=(item) (opens(cx, "rename-box"))>
                        icon(data: iconify_icon!("lucide:pencil"))
                        "Rename box"
                    </button>
                    <button class=(item) type="button" data-act="rekey-open">
                        icon(data: iconify_icon!("lucide:key-round"))
                        "Change passkey"
                    </button>
                    <button class=(item) type="button" data-act="key-file-ask">
                        icon(data: iconify_icon!("lucide:file-key"))
                        "Download key file…"
                    </button>
                    <button
                        class="menu-item text-destructive"
                        (opens(cx, "delete-box"))
                    >
                        icon(data: iconify_icon!("lucide:trash-2"))
                        "Delete box"
                    </button>
                )
            )
        </div>
    </div>
})
}

/// A box with items in it, before its passkey is entered.
#[component]
async fn locked_panel(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <form data-submit="unlock" class="panel anim-up max-w-md">
        <div class="flex items-start gap-3.5">
            <div class="spec-icon">
                icon(
                    data: iconify_icon!("lucide:lock"),
                    attrs: attributes! { class="size-5" }
                )
            </div>
            <div>
                <h2 class="font-display text-lg font-semibold">"Box is locked"</h2>
                <p class="mt-0.5 text-sm text-muted-foreground">
                    "Enter this box's passkey to decrypt its items locally."
                </p>
            </div>
        </div>
        passkey_field(id: "passkey", title: "Passkey")
        <p data-error="" class="alert" role="alert" hidden=""></p>
        button(
            size: ButtonSize::Lg,
            attrs: attributes! {
                type="submit"
                class="h-11 w-full"
                disabled=""
                data-wasm=""
            },
            icon(
                data: iconify_icon!("lucide:lock-open"),
                attrs: attributes! { class="size-4" }
            )
            "Open box"
        )
        <div class="key-file-alt">
            <span class="key-file-or">"or"</span>
            // A label opens the file picker by itself. The input has no `name`: the file
            // is read in the browser, and no form can send it.
            <label for="key-file-input" class="key-file-pick">
                icon(
                    data: iconify_icon!("lucide:file-key"),
                    attrs: attributes! { class="size-4" }
                )
                "Use a key file"
            </label>
            <input
                type="file"
                id="key-file-input"
                accept=".txt,text/plain"
                class="sr-only"
                aria-label="Use a key file"
            >
        </div>
    </form>
})
}

/// An empty box: choose the passkey for its first item.
#[component]
async fn new_panel(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <form data-submit="choose-passkey" class="panel anim-up max-w-md">
        <div class="flex items-start gap-3.5">
            <div class="spec-icon">
                icon(
                    data: iconify_icon!("lucide:key-round"),
                    attrs: attributes! { class="size-5" }
                )
            </div>
            <div>
                <h2 class="font-display text-xl font-semibold">"Choose a passkey"</h2>
                <p class="mt-1 text-sm text-muted-foreground">
                    "This box is empty. Whatever you put in it will only open with this passkey, and nobody can reset it for you."
                </p>
            </div>
        </div>
        passkey_field(id: "passkey-new", title: "Passkey", rated: true)
        passkey_field(id: "passkey-repeat", title: "Same passkey again")
        <p data-error="" class="alert" role="alert" hidden=""></p>
        button(
            size: ButtonSize::Lg,
            attrs: attributes! {
                type="submit"
                class="h-11 w-full"
                disabled=""
                data-wasm=""
            },
            "Use this passkey"
        )
    </form>
})
}

/// Suggests a key file, says when one no longer works, or that the box was opened with
/// one. `crates/vault-web/src/vault/recovery.rs` picks the `data-variant`.
#[component]
async fn key_file_notice(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <div
        id="key-file-notice"
        class="key-notice"
        data-variant="new"
        role="status"
        hidden=""
    >
        <span class="key-notice-icon">
            icon(
                data: iconify_icon!("lucide:file-key"),
                attrs: attributes! { class="size-4" }
            )
        </span>
        <p class="min-w-0 text-sm text-pretty">
            <span class="kv-new">
                <span class="font-medium">"Keep a key file for this box. "</span>
                <span class="text-muted-foreground">
                    "If you forget its passkey, it's the only way back in."
                </span>
            </span>
            <span class="kv-stale">
                <span class="font-medium">
                    "Your old key file no longer opens this box. "
                </span>
                <span class="text-muted-foreground">
                    "The passkey changed, so download a new one."
                </span>
            </span>
            <span class="kv-outdated">
                <span class="font-medium">"Opened with an older key file. "</span>
                <span class="text-muted-foreground">
                    "Items saved since then only open with this box's passkey or its newest key file."
                </span>
            </span>
            <span class="kv-recovered">
                <span class="font-medium">"Opened with a key file. "</span>
                <span class="text-muted-foreground">
                    "It's read-only until you set a new passkey."
                </span>
            </span>
        </p>
        <div class="flex shrink-0 items-center gap-1">
            <button
                type="button"
                data-act="key-file-ask"
                class="notice-action kv-new kv-stale"
            >
                "Download"
            </button>
            <button
                type="button"
                data-act="rekey-open"
                class="notice-action kv-recovered"
            >
                "Set a new passkey"
            </button>
            <button
                type="button"
                data-act="key-file-dismiss"
                class="icon-button size-8 kv-new kv-stale"
                aria-label="Not now"
                title="Not now"
            >
                icon(
                    data: iconify_icon!("lucide:x"),
                    attrs: attributes! { class="size-4" }
                )
            </button>
        </div>
    </div>
})
}

#[component]
async fn open_panel(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    key_file_notice()
    <div class="flex flex-wrap items-center gap-3">
        <div
            id="item-tools"
            class="flex flex-1 flex-wrap items-center gap-2.5 max-sm:order-last max-sm:basis-full"
        >
            input(
                attrs: attributes! {
                    type="search"
                    class="h-10 sm:max-w-56"
                    placeholder="Find an item"
                    aria-label="Find an item"
                    autocomplete="off"
                    data-filter="items"
                }
            )
            <select aria-label="Sort items" data-sort="items" class="select-field h-10">
                <option value="default">"Oldest first"</option>
                <option value="name">"Name (A–Z)"</option>
                <option value="updated">"Recently updated"</option>
                <option value="created">"Newest created"</option>
            </select>
            button(
                variant: ButtonVariant::Ghost,
                size: ButtonSize::Lg,
                attrs: attributes! { type="button" data-act="show-all" aria-pressed="false" },
                "Show all"
            )
        </div>
        button(
            size: ButtonSize::Lg,
            attrs: attributes! { type="button" data-act="add-item" class="ml-auto" },
            icon(
                data: iconify_icon!("lucide:plus"),
                attrs: attributes! { class="size-4" }
            )
            "Add item"
        )
    </div>
    <div id="new-item"></div>
    <ul id="items" class="mt-6 flex flex-col gap-3"></ul>
    <p id="items-empty" class="mt-6 text-muted-foreground" hidden="">
        "Nothing in here yet. The passkey takes effect when you save the first item."
    </p>
    <p id="items-none" class="mt-6 text-muted-foreground" hidden="">
        "No item has that in its name."
    </p>
    <div id="damaged" class="panel mt-10 max-w-md" hidden="">
        <div>
            <h2 class="font-display text-xl" data-title=""></h2>
            <p class="damaged-note mt-1.5 text-sm text-muted-foreground">
                "These don't open with the key this box was opened with. They were damaged or changed outside of this app. A backup of the database, or an export, may still have them."
            </p>
            <p class="stale-key-note mt-1.5 text-sm text-muted-foreground">
                "You opened this box with a key file from before its latest passkey, so these are most likely just newer than that file. Open the box with its passkey or newest key file to read them."
            </p>
        </div>
        <button
            (opens(cx, "delete-damaged"))
            class="cursor-pointer self-start rounded-md text-sm text-muted-foreground underline underline-offset-4 outline-none hover:text-foreground focus-visible:ring-[3px] focus-visible:ring-ring/50"
        >
            "Delete what can't be read"
        </button>
    </div>
})
}

#[component]
async fn box_dialogs(cx: &Cx, id: i32, name: &str, items: usize) -> Result<impl View> {
  Ok(view! {
    modal(
        id: "rename-box",
        title: "Rename box",
        <form
            method="post"
            action=(href!(boxes::rename, box_id: id))
            data-submit="in-place"
            class="mt-5 flex flex-col gap-6"
        >
            name_field(id: "rename-box-name", value: name)
            <div class="flex justify-end gap-2">
                modal_cancel(id: "rename-box")
                button(attrs: attributes! { type="submit" }, "Rename")
            </div>
        </form>
    )
    modal(
        id: "delete-box",
        title: "Delete box",
        <form
            method="post"
            action=(href!(boxes::delete, box_id: id))
            data-submit="in-place"
            class="mt-3 flex flex-col gap-6"
        >
            <p class="text-muted-foreground">
                "This deletes “"
                <span class="font-medium break-words text-foreground">(name)</span>
                "” and everything in it. It can't be undone."
            </p>
            if items > 0 {
                <div class="flex flex-col gap-1.5">
                    label(
                        attrs: attributes! { for="delete-box-confirm" },
                        "Type the box's name to confirm"
                    )
                    input(
                        attrs: attributes! {
                            id="delete-box-confirm"
                            name="confirm"
                            class="h-11"
                            required=""
                            autocomplete="off"
                        }
                    )
                </div>
            }
            <div class="flex justify-end gap-2">
                modal_cancel(id: "delete-box")
                button(
                    variant: ButtonVariant::Destructive,
                    attrs: attributes! { type="submit" },
                    "Delete box"
                )
            </div>
        </form>
    )
    modal(
        id: "delete-item",
        title: "Delete item",
        <form data-submit="delete-item" class="mt-3 flex flex-col gap-6">
            <p class="text-muted-foreground">
                "This deletes “"
                <span data-item-name="" class="font-medium break-words text-foreground"></span>
                "”. It can't be undone."
            </p>
            <p data-error="" class="alert" role="alert" hidden=""></p>
            <div class="flex justify-end gap-2">
                modal_cancel(id: "delete-item")
                button(
                    variant: ButtonVariant::Destructive,
                    attrs: attributes! { type="submit" },
                    "Delete item"
                )
            </div>
        </form>
    )
    modal(
        id: "delete-damaged",
        title: "Delete unreadable items",
        <form data-submit="delete-damaged" class="mt-3 flex flex-col gap-6">
            <p class="text-muted-foreground">
                "This deletes every item in this box that can't be read with its key. You haven't seen what's in them, and it can't be undone. Opened with a key file? Make sure it's the newest one for this box first."
            </p>
            <p data-error="" class="alert" role="alert" hidden=""></p>
            <div class="flex justify-end gap-2">
                modal_cancel(id: "delete-damaged")
                button(
                    variant: ButtonVariant::Destructive,
                    attrs: attributes! { type="submit" },
                    "Delete unreadable items"
                )
            </div>
        </form>
    )
    modal(
        id: "key-file",
        title: "Download a key file",
        <div class="mt-3 flex flex-col gap-5">
            <p class="text-muted-foreground">
                "A key file opens this box without its passkey: your way back in if you ever forget it."
            </p>
            <ul class="key-facts">
                <li>
                    icon(data: iconify_icon!("lucide:shield-alert"))
                    <span>
                        <span class="font-medium text-foreground">
                            "Treat it like the passkey. "
                        </span>
                        "Whoever has it and can sign in as you can read this box."
                    </span>
                </li>
                <li>
                    icon(data: iconify_icon!("lucide:hard-drive"))
                    <span>
                        <span class="font-medium text-foreground">
                            "Keep it offline. "
                        </span>
                        "On a USB stick or printed, never next to an export of your vault."
                    </span>
                </li>
                <li>
                    icon(data: iconify_icon!("lucide:refresh-cw"))
                    <span>
                        <span class="font-medium text-foreground">
                            "It stops working "
                        </span>
                        "when this box's passkey changes or it's emptied. You'll be reminded."
                    </span>
                </li>
            </ul>
            <div class="flex justify-end gap-2">
                modal_cancel(id: "key-file")
                button(
                    attrs: attributes! { type="button" data-act="key-file-save" },
                    icon(
                        data: iconify_icon!("lucide:download"),
                        attrs: attributes! { class="size-4" }
                    )
                    "Download key file"
                )
            </div>
        </div>
    )
    modal(
        id: "rekey-box",
        title: "Change passkey",
        <form data-submit="rekey" class="mt-3 flex flex-col gap-5">
            <p class="text-muted-foreground">
                "Every item in this box is encrypted again with the new passkey. Either all of them change or none do."
            </p>
            passkey_field(id: "rekey-new", title: "New passkey", rated: true)
            passkey_field(id: "rekey-repeat", title: "Same passkey again")
            <p data-error="" class="alert" role="alert" hidden=""></p>
            <div class="flex justify-end gap-2">
                modal_cancel(id: "rekey-box")
                button(attrs: attributes! { type="submit" }, "Change passkey")
            </div>
        </form>
    )
})
}

/// Copied and filled by `crates/vault-web` (text only, never HTML).
#[component]
async fn templates(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    <template id="tpl-item">
        <li class="item">
            <div class="flex items-center gap-1 pr-2">
                <button
                    type="button"
                    data-act="toggle"
                    aria-expanded="false"
                    class="item-toggle"
                >
                    icon(
                        data: iconify_icon!("lucide:chevron-right"),
                        attrs: attributes! { class="item-chevron" }
                    )
                    <span data-name="" class="min-w-0 font-medium break-words"></span>
                </button>
                <span
                    data-rel-time=""
                    class="hidden shrink-0 font-mono text-xs text-muted-foreground sm:inline"
                    hidden=""
                ></span>
                <div class="group/popover contents">
                    <button
                        type="button"
                        data-item-info-btn=""
                        class="icon-button tip-trigger size-8"
                        aria-label="Item info"
                    >
                        icon(
                            data: iconify_icon!("lucide:info"),
                            attrs: attributes! { class="size-3.5" }
                        )
                    </button>
                    <div
                        data-item-info-pop=""
                        popover="auto"
                        class=(topcoat::view::class!(
                            floating_variants(
                                FloatingAnchor::Invoker,
                                FloatingSide::Bottom,
                                FloatingAlign::End,
                            ),
                            "w-64 rounded-lg border border-border bg-popover p-3 text-popover-foreground shadow-sm outline-none",
                        ))
                    >
                        <dl class="info-list">
                            <div class="info-row">
                                <dt>"Item ID"</dt>
                                <dd data-item-id="" class="font-mono"></dd>
                            </div>
                            <div class="info-row">
                                <dt>"Created"</dt>
                                <dd data-item-created="">"Not recorded"</dd>
                            </div>
                            <div class="info-row">
                                <dt>"Modified"</dt>
                                <dd data-item-updated="">"Not recorded"</dd>
                            </div>
                        </dl>
                    </div>
                </div>
                <button
                    type="button"
                    data-act="copy-item"
                    class="icon-button"
                    aria-label="Copy contents"
                    title="Copy contents"
                >
                    icon(
                        data: iconify_icon!("lucide:copy"),
                        attrs: attributes! { class="size-4" }
                    )
                </button>
                <button
                    type="button"
                    data-act="edit-item"
                    class="icon-button"
                    aria-label="Edit"
                    title="Edit"
                >
                    icon(
                        data: iconify_icon!("lucide:pencil"),
                        attrs: attributes! { class="size-4" }
                    )
                </button>
                <button
                    type="button"
                    data-act="delete-item-open"
                    class="icon-button"
                    aria-label="Delete"
                    title="Delete"
                >
                    icon(
                        data: iconify_icon!("lucide:trash-2"),
                        attrs: attributes! { class="size-4" }
                    )
                </button>
            </div>
            <div data-body="" class="item-body" hidden=""></div>
        </li>
    </template>
    <template id="tpl-line">
        <div class="line">
            <span class="min-w-0 flex-1 break-words whitespace-pre-wrap">
                <span data-label="" class="text-muted-foreground"></span>
                <span data-value=""></span>
            </span>
            <button
                type="button"
                data-act="copy-line"
                class="icon-button size-7"
                aria-label="Copy this line"
                title="Copy"
            >
                icon(
                    data: iconify_icon!("lucide:copy"),
                    attrs: attributes! { class="size-3.5" }
                )
            </button>
        </div>
    </template>
    <template id="tpl-editor">
        <form data-submit="save-item" data-editor="" class="panel">
            <label class="flex flex-col gap-1.5">
                <span class="text-sm font-medium">"Name"</span>
                input(
                    attrs: attributes! {
                        data-field="name"
                        class="h-11"
                        required=""
                        autocomplete="off"
                        spellcheck="false"
                    }
                )
            </label>
            <label class="flex flex-col gap-1.5">
                <span class="text-sm font-medium">"Contents"</span>
                <textarea
                    data-field="text"
                    rows="5"
                    class="field font-mono"
                    autocomplete="off"
                    autocapitalize="none"
                    spellcheck="false"
                    placeholder="user: \npassword: "
                ></textarea>
            </label>
            <p data-error="" class="alert" role="alert" hidden=""></p>
            <div class="flex flex-wrap items-center gap-2">
                button(
                    variant: ButtonVariant::Outline,
                    attrs: attributes! {
                        type="button"
                        data-act="generate"
                        title="Insert a random password where the cursor is"
                    },
                    icon(
                        data: iconify_icon!("lucide:dices"),
                        attrs: attributes! { class="size-4" }
                    )
                    "Generate password"
                )
                <span class="flex-1"></span>
                button(
                    variant: ButtonVariant::Ghost,
                    attrs: attributes! { type="button" data-act="cancel-edit" },
                    "Cancel"
                )
                button(attrs: attributes! { type="submit" }, "Save")
            </div>
        </form>
    </template>
})
}
