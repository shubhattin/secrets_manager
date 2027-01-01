//! The landing page. Its two moving parts run on the same code as the vault:
//!
//! - a wall of doors to open (checkboxes and CSS, so they work without scripts;
//!   `crates/vault-web` unscrambles the slip inside, tracks open count, casts a
//!   pointer sheen, and nudges doors ajar)
//! - "Lock something yourself": real encryption of whatever is typed, in the
//!   browser. Nothing typed there is sent anywhere.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  view::{View, attributes, component, view},
};

use crate::components::button::{ButtonSize, ButtonVariant, button_variants};
use crate::components::door::{brand_mark, door_leaf};
use crate::components::header::site_header;
use crate::components::icon::icon;
use crate::components::passkey::passkey_field;

/// Number, name, and what's on the slip inside. All made up.
const SAMPLE_BOXES: [(i32, &str, &str); 12] = [
  (101, "Home Wi-Fi", "mango-tree-42"),
  (102, "Bank", "PIN 0000 (sample)"),
  (103, "Work mail", "otter!lamp9"),
  (104, "Passport", "Z0000000"),
  (105, "Servers", "root / not-this"),
  (106, "Gym locker", "14-32-08"),
  (107, "Tax portal", "ledger+rain7"),
  (108, "Recovery codes", "8f2k 11xq 90ab"),
  (109, "Grandma's recipe", "one more clove"),
  (110, "Domain names", "renew in March"),
  (111, "Bike lock", "7-7-4-1"),
  (112, "Journal", "today was good"),
];

#[component]
pub async fn landing(cx: &Cx) -> Result<impl View> {
  Ok(view! {
    site_header()
    <main id="main" class="overflow-x-clip">
        <section class="vault-backdrop">
            <div
                class="mx-auto grid max-w-6xl items-center gap-12 px-4 pt-12 pb-20 sm:px-6 lg:grid-cols-[5fr_6.2fr] lg:gap-14 lg:pt-20 lg:pb-28"
            >
                <div>
                    <div class="anim-up">
                        <span class="eyebrow-pill">
                            <span class="status-dot" aria-hidden="true"></span>
                            "Argon2id + XChaCha20-Poly1305"
                        </span>
                    </div>
                    <h1
                        class="anim-up anim-d1 mt-6 font-display text-[2.65rem] leading-[1.03] font-bold text-balance sm:text-[3.75rem]"
                    >
                        "Every secret in its own "
                        <span class="text-primary">"locked box."</span>
                    </h1>
                    <p
                        class="anim-up anim-d2 mt-6 max-w-[46ch] text-base leading-relaxed text-muted-foreground sm:text-lg"
                    >
                        "Keep passwords, PINs and private notes in deposit boxes that only open with their passkey. Encrypted locally in WebAssembly, so the server only ever holds ciphertext it cannot read."
                    </p>
                    <div class="anim-up anim-d3 mt-8 flex flex-wrap items-center gap-3">
                        <a
                            href="/login"
                            class=(topcoat::view::class!(
                                button_variants(ButtonVariant::Primary, ButtonSize::Lg),
                                "group h-12 px-6 text-[0.95rem]",
                            ))
                        >
                            "Open your vault"
                            icon(
                                data: iconify_icon!("lucide:arrow-right"),
                                attrs: attributes! {
                                    class="size-4 transition-transform duration-200 group-hover:translate-x-0.5"
                                }
                            )
                        </a>
                        <a
                            href="#try"
                            class=(topcoat::view::class!(
                                button_variants(ButtonVariant::Outline, ButtonSize::Lg),
                                "h-12 px-6 text-[0.95rem]",
                            ))
                        >
                            icon(
                                data: iconify_icon!("lucide:key-round"),
                                attrs: attributes! { class="size-4 text-primary" }
                            )
                            "Try the lock"
                        </a>
                    </div>
                    <dl
                        class="anim-up anim-d4 mt-10 grid grid-cols-3 gap-4 border-t border-border/75 pt-6"
                    >
                        <div>
                            <dt class="font-mono text-xs font-medium text-foreground">
                                "Argon2id"
                            </dt>
                            <dd class="mt-1 text-xs text-muted-foreground">
                                "Memory-hard against guessing"
                            </dd>
                        </div>
                        <div>
                            <dt class="font-mono text-xs font-medium text-foreground">
                                "XChaCha20-Poly1305"
                            </dt>
                            <dd class="mt-1 text-xs text-muted-foreground">
                                "Authenticated, tamper-evident"
                            </dd>
                        </div>
                        <div>
                            <dt class="font-mono text-xs font-medium text-foreground">
                                "Per-box salted keys"
                            </dt>
                            <dd class="mt-1 text-xs text-muted-foreground">
                                "Never stored in the clear"
                            </dd>
                        </div>
                    </dl>
                </div>

                <div class="anim-up anim-d2">
                    <div id="showcase-chassis" class="vault-chassis">
                        <div class="chassis-bar">
                            <span class="flex items-center gap-2">
                                icon(
                                    data: iconify_icon!("lucide:lock"),
                                    attrs: attributes! { class="size-3.5 text-primary" }
                                )
                                "Vault 01 · Boxes 101–112"
                            </span>
                            <div class="flex items-center gap-2">
                                <span id="showcase-count" class="chassis-pill">
                                    "0 / 12 open"
                                </span>
                                <button
                                    id="showcase-reset"
                                    type="button"
                                    data-act="close-showcase"
                                    class="chassis-reset"
                                    hidden=""
                                >
                                    icon(
                                        data: iconify_icon!("lucide:rotate-ccw"),
                                        attrs: attributes! { class="size-3" }
                                    )
                                    "Lock all"
                                </button>
                            </div>
                        </div>
                        <div id="showcase" class="wall">
                            for (number, name, slip) in SAMPLE_BOXES {
                                <label class="door">
                                    <input
                                        type="checkbox"
                                        class="sr-only"
                                        aria-label=(format!("Open sample box {number}, {name}"))
                                    >
                                    <span class="door-inside">
                                        <span class="door-slip" data-plain=(slip)>(slip)</span>
                                    </span>
                                    door_leaf(number: Some(number), name: name)
                                </label>
                            }
                        </div>
                    </div>
                    <p
                        class="mt-4 flex items-center justify-center gap-2 text-center text-xs text-muted-foreground sm:text-sm"
                    >
                        "Interactive sample cabinet — click any door to turn its lock and inspect the slip."
                    </p>
                </div>
            </div>
        </section>

        <section id="try" class="reveal-section border-y border-border/80 bg-card/35">
            <div class="mx-auto max-w-6xl px-4 py-16 sm:px-6 lg:py-24">
                <div class="flex flex-wrap items-end justify-between gap-4">
                    <div>
                        <span class="step-tag">
                            <span class="step-num">"01"</span>
                            "Interactive demo"
                        </span>
                        <h2
                            class="mt-3 font-display text-3xl font-semibold text-balance sm:text-4xl"
                        >
                            "Lock something yourself"
                        </h2>
                        <p class="mt-3 max-w-[58ch] text-muted-foreground">
                            "This runs the vault's exact Rust encryption compiled to WebAssembly right in this tab. Nothing typed here ever touches a network."
                        </p>
                    </div>
                    <div class="flex flex-wrap gap-2">
                        <button
                            type="button"
                            data-act="demo-sample"
                            class=(topcoat::view::class!(
                                button_variants(ButtonVariant::Outline, ButtonSize::Sm),
                                "font-mono text-xs",
                            ))
                        >
                            icon(
                                data: iconify_icon!("lucide:key-round"),
                                attrs: attributes! { class="size-3.5 text-primary" }
                            )
                            "Fill sample passkey"
                        </button>
                        <button
                            id="demo-tamper"
                            type="button"
                            data-act="demo-tamper"
                            aria-pressed="false"
                            disabled=""
                            title="Change one character of the ciphertext, as someone with access to the database could"
                            class=(topcoat::view::class!(
                                button_variants(ButtonVariant::Outline, ButtonSize::Sm),
                                "font-mono text-xs",
                            ))
                        >
                            icon(
                                data: iconify_icon!("lucide:pencil"),
                                attrs: attributes! { class="size-3.5 text-primary" }
                            )
                            <span data-label="">"Tamper 1 char"</span>
                        </button>
                    </div>
                </div>

                <div id="demo" class="workbench mt-10">
                    <div class="workbench-head">
                        <div
                            class="flex items-center gap-2.5 font-mono text-xs text-muted-foreground"
                        >
                            icon(
                                data: iconify_icon!("lucide:cpu"),
                                attrs: attributes! { class="size-4 text-primary" }
                            )
                            <span class="font-medium text-foreground">
                                "vault-core"
                            </span>
                            <span>"·"</span>
                            <span>"client-side workbench"</span>
                        </div>
                        <span
                            id="demo-status"
                            class="workbench-badge"
                            data-sealed="false"
                        >
                            "Awaiting passkey"
                        </span>
                    </div>

                    <div
                        class="grid gap-8 p-5 sm:p-6 lg:grid-cols-[1fr_1.15fr] lg:gap-10 lg:p-8"
                    >
                        <div class="flex flex-col gap-5">
                            <span class="step-tag">
                                <span class="step-num">"1"</span>
                                "Plaintext & passkey"
                            </span>
                            <div class="flex flex-col gap-1.5">
                                <label for="demo-text" class="text-sm font-medium">
                                    "Your note"
                                </label>
                                <textarea
                                    id="demo-text"
                                    rows="4"
                                    maxlength="400"
                                    spellcheck="false"
                                    autocomplete="off"
                                    class="field"
                                >
                                    "The spare key is under the blue pot."
                                </textarea>
                            </div>
                            passkey_field(
                                id: "demo-passkey",
                                title: "Its passkey",
                                rated: true
                            )
                        </div>

                        <div class="flex flex-col gap-3">
                            <span class="step-tag">
                                <span class="step-num">"2"</span>
                                "What the server would store"
                            </span>
                            <div
                                id="demo-chamber"
                                class="cipher-chamber"
                                data-sealed="false"
                            >
                                <div class="cipher-bar">
                                    <span>"XChaCha20-Poly1305"</span>
                                    <span id="demo-meta">"Argon2id · waiting"</span>
                                </div>
                                <output
                                    id="demo-cipher"
                                    for="demo-text demo-passkey"
                                    class="cipher-body"
                                >
                                    "Pick a passkey to lock the note."
                                </output>
                            </div>
                        </div>
                    </div>

                    <div
                        class="grid items-end gap-5 border-t border-border/80 bg-background/35 p-5 sm:p-6 lg:grid-cols-[1fr_1.15fr] lg:gap-10 lg:px-8 lg:py-6"
                    >
                        <div class="flex flex-col gap-3">
                            <span class="step-tag">
                                <span class="step-num">"3"</span>
                                "Verify unlock"
                            </span>
                            passkey_field(
                                id: "demo-attempt",
                                title: "Try opening it with a passkey"
                            )
                        </div>
                        <div
                            id="demo-result"
                            role="status"
                            data-result="idle"
                            class="verify-readout"
                        >
                            icon(
                                data: iconify_icon!("lucide:lock"),
                                attrs: attributes! { class="size-4 shrink-0" }
                            )
                            <span data-result-text="" class="min-w-0 break-words">
                                "Enter the same passkey, or a wrong one."
                            </span>
                        </div>
                    </div>
                </div>
            </div>
        </section>

        <section class="reveal-section mx-auto max-w-6xl px-4 py-16 sm:px-6 lg:py-24">
            <div class="grid gap-12 lg:grid-cols-2 lg:gap-14">
                <div>
                    <span class="step-tag">
                        <span class="step-num">"02"</span>
                        "Vault mechanics"
                    </span>
                    <h2 class="mt-3 font-display text-3xl font-semibold">
                        "How the vault behaves"
                    </h2>
                    <div class="mt-6 flex flex-col gap-3.5">
                        <article class="spec-card">
                            <div class="spec-icon">
                                icon(
                                    data: iconify_icon!("lucide:key-round"),
                                    attrs: attributes! { class="size-5" }
                                )
                            </div>
                            <div>
                                <h3 class="font-medium text-foreground">
                                    "One passkey per box"
                                </h3>
                                <p
                                    class="mt-1 text-sm leading-relaxed text-muted-foreground"
                                >
                                    "Give each box its own passkey, or reuse one and it automatically opens your other boxes as you move between them."
                                </p>
                            </div>
                        </article>
                        <article class="spec-card">
                            <div class="spec-icon">
                                icon(
                                    data: iconify_icon!("lucide:clock"),
                                    attrs: attributes! { class="size-5" }
                                )
                            </div>
                            <div>
                                <h3 class="font-medium text-foreground">
                                    "It locks itself"
                                </h3>
                                <p
                                    class="mt-1 text-sm leading-relaxed text-muted-foreground"
                                >
                                    "Leave it idle for five minutes, or close the tab, and every box shuts again. Unsaved typing is kept encrypted until you reopen it."
                                </p>
                            </div>
                        </article>
                        <article class="spec-card">
                            <div class="spec-icon">
                                icon(
                                    data: iconify_icon!("lucide:eye-off"),
                                    attrs: attributes! { class="size-5" }
                                )
                            </div>
                            <div>
                                <h3 class="font-medium text-foreground">
                                    "Copy without showing"
                                </h3>
                                <p
                                    class="mt-1 text-sm leading-relaxed text-muted-foreground"
                                >
                                    "Secret contents stay hidden from the DOM until you expand them. Copy a whole note, or just the value on a single line."
                                </p>
                            </div>
                        </article>
                    </div>
                </div>

                <div>
                    <span class="step-tag">
                        <span class="step-num">"03"</span>
                        "Honest boundaries"
                    </span>
                    <h2 class="mt-3 font-display text-3xl font-semibold">
                        "Before you rely on it"
                    </h2>
                    <div class="mt-6 flex flex-col gap-3.5">
                        <article class="spec-card spec-card-warn">
                            <div class="spec-icon">
                                icon(
                                    data: iconify_icon!("lucide:shield-alert"),
                                    attrs: attributes! { class="size-5" }
                                )
                            </div>
                            <div>
                                <h3 class="font-medium text-foreground">
                                    "A lost passkey can't be reset"
                                </h3>
                                <p
                                    class="mt-1 text-sm leading-relaxed text-muted-foreground"
                                >
                                    "Nobody else holds your key, so nobody can recover a box for you. Keep a backup of critical passkeys somewhere offline."
                                </p>
                            </div>
                        </article>
                        <article class="spec-card spec-card-warn">
                            <div class="spec-icon">
                                icon(
                                    data: iconify_icon!("lucide:triangle-alert"),
                                    attrs: attributes! { class="size-5" }
                                )
                            </div>
                            <div>
                                <h3 class="font-medium text-foreground">
                                    "Short passkeys can be guessed"
                                </h3>
                                <p
                                    class="mt-1 text-sm leading-relaxed text-muted-foreground"
                                >
                                    "Argon2id makes every guess cost 32 MiB of memory and real time, so someone with a copy of the database can try far fewer. A short or common passkey still falls in the end: use four or more random words."
                                </p>
                            </div>
                        </article>
                        <article class="spec-card spec-card-warn">
                            <div class="spec-icon">
                                icon(
                                    data: iconify_icon!("lucide:tag"),
                                    attrs: attributes! { class="size-5" }
                                )
                            </div>
                            <div>
                                <h3 class="font-medium text-foreground">
                                    "Box names aren't encrypted"
                                </h3>
                                <p
                                    class="mt-1 text-sm leading-relaxed text-muted-foreground"
                                >
                                    "Only what sits inside each box is sealed. Name a box “Bank”, not your actual account number."
                                </p>
                            </div>
                        </article>
                    </div>
                </div>
            </div>
        </section>

        <section class="reveal-section mx-auto max-w-6xl px-4 pb-16 sm:px-6 lg:pb-24">
            <div class="vault-cta">
                <div
                    class="flex flex-col items-start justify-between gap-6 sm:flex-row sm:items-center"
                >
                    <div class="flex items-start gap-4">
                        <div class="hidden shrink-0 sm:block">
                            brand_mark(size: "size-11")
                        </div>
                        <div>
                            <h2 class="font-display text-2xl font-semibold sm:text-3xl">
                                "Your own wall of locked boxes"
                            </h2>
                            <p
                                class="mt-1.5 max-w-[46ch] text-sm text-muted-foreground sm:text-base"
                            >
                                "Sign in to create your first box. Your passkeys stay strictly in your browser's memory."
                            </p>
                        </div>
                    </div>
                    <a
                        href="/login"
                        class=(topcoat::view::class!(
                            button_variants(ButtonVariant::Primary, ButtonSize::Lg),
                            "group h-12 shrink-0 px-6 text-[0.95rem]",
                        ))
                    >
                        "Open your vault"
                        icon(
                            data: iconify_icon!("lucide:arrow-right"),
                            attrs: attributes! {
                                class="size-4 transition-transform duration-200 group-hover:translate-x-0.5"
                            }
                        )
                    </a>
                </div>
            </div>
        </section>
    </main>
    <footer class="border-t border-border/80">
        <div
            class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-8 sm:px-6"
        >
            <div class="flex items-center gap-2.5 text-sm text-muted-foreground">
                icon(
                    data: iconify_icon!("lucide:shield-check"),
                    attrs: attributes! { class="size-4 text-primary" }
                )
                "Encrypted in your browser with XChaCha20-Poly1305, under a salted Argon2id key per box."
            </div>
            <a
                href="/login"
                class="inline-flex items-center gap-1.5 text-sm font-medium text-primary hover:underline"
            >
                "Open your vault"
                icon(
                    data: iconify_icon!("lucide:arrow-right"),
                    attrs: attributes! { class="size-4" }
                )
            </a>
        </div>
    </footer>
})
}
