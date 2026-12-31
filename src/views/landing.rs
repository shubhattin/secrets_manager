//! The landing page. Its two moving parts run on the same code as the vault:
//!
//! - a wall of doors to open (checkboxes and CSS, so they work without scripts;
//!   `crates/vault-web` unscrambles the slip inside and nudges doors ajar)
//! - "Lock something yourself": real encryption of whatever is typed, in the
//!   browser. Nothing typed there is sent anywhere.

use topcoat::{
  Result,
  context::Cx,
  icon::iconify::iconify_icon,
  view::{View, attributes, component, view},
};

use crate::components::button::{ButtonSize, ButtonVariant, button_variants};
use crate::components::door::door_leaf;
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
        <section
            class="mx-auto grid max-w-6xl items-center gap-12 px-4 pt-12 pb-20 sm:px-6 lg:grid-cols-[5fr_6fr] lg:gap-16 lg:pt-20 lg:pb-28"
        >
            <div>
                <h1
                    class="font-display text-[2.6rem] leading-[1.05] text-balance sm:text-6xl"
                >
                    "Every secret in its own locked box"
                </h1>
                <p class="mt-6 max-w-[46ch] text-lg text-muted-foreground">
                    "Keep passwords, PINs and private notes in boxes that only open with their passkey. They're encrypted in your browser, so the server stores text it can't read."
                </p>
                <div class="mt-8 flex flex-wrap gap-3">
                    <a
                        href="/login"
                        class=(topcoat::view::class!(
                            button_variants(ButtonVariant::Primary, ButtonSize::Lg),
                            "h-12 px-6 text-base",
                        ))
                    >
                        "Open your vault"
                    </a>
                    <a
                        href="#try"
                        class=(topcoat::view::class!(
                            button_variants(ButtonVariant::Outline, ButtonSize::Lg),
                            "h-12 px-6 text-base",
                        ))
                    >
                        "Try the lock"
                    </a>
                </div>
            </div>
            <div>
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
                            door_leaf(number: number, name: name)
                        </label>
                    }
                </div>
                <p class="mt-4 text-center text-sm text-muted-foreground">
                    "Sample boxes. Open a door to look inside."
                </p>
            </div>
        </section>

        <section id="try" class="border-y border-border bg-card">
            <div class="mx-auto max-w-6xl px-4 py-16 sm:px-6 lg:py-24">
                <h2 class="font-display text-3xl text-balance sm:text-4xl">
                    "Lock something yourself"
                </h2>
                <p class="mt-3 max-w-[60ch] text-muted-foreground">
                    "This runs the vault's real encryption, here in your browser. Nothing you type on this page is sent anywhere."
                </p>
                <div
                    id="demo"
                    class="mt-10 grid gap-x-10 gap-y-8 lg:grid-cols-[1fr_1.1fr]"
                >
                    <div class="flex flex-col gap-5">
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
                    <div class="flex flex-col">
                        <p class="text-sm font-medium">"What the server would store"</p>
                        <output
                            id="demo-cipher"
                            for="demo-text demo-passkey"
                            class="cipher mt-1.5 flex-1"
                        >
                            "Pick a passkey to lock the note."
                        </output>
                    </div>
                    <div
                        class="border-t border-border pt-8 lg:col-span-2 lg:grid lg:grid-cols-[1fr_1.1fr] lg:gap-x-10"
                    >
                        passkey_field(id: "demo-attempt", title: "Now try to open it")
                        <p
                            id="demo-result"
                            role="status"
                            class="mt-4 flex min-h-11 items-center text-muted-foreground data-[result=open]:font-medium data-[result=open]:text-accent-foreground data-[result=shut]:text-destructive lg:mt-6.5"
                        >
                            "Enter the same passkey, or a wrong one."
                        </p>
                    </div>
                </div>
            </div>
        </section>

        <section class="mx-auto max-w-6xl px-4 py-16 sm:px-6 lg:py-24">
            <div class="grid gap-12 lg:grid-cols-2 lg:gap-20">
                <div>
                    <h2 class="font-display text-3xl">"How the vault behaves"</h2>
                    <dl class="mt-6 divide-y divide-border">
                        <div class="py-4">
                            <dt class="font-medium">"One passkey per box"</dt>
                            <dd class="mt-1 text-muted-foreground">
                                "Give each box its own, or reuse one and it opens your other boxes as you go."
                            </dd>
                        </div>
                        <div class="py-4">
                            <dt class="font-medium">"It locks itself"</dt>
                            <dd class="mt-1 text-muted-foreground">
                                "Leave it alone for five minutes, or close the tab, and every box is shut again. Unsaved typing is kept, encrypted, until you open the box again."
                            </dd>
                        </div>
                        <div class="py-4">
                            <dt class="font-medium">"Copy without showing"</dt>
                            <dd class="mt-1 text-muted-foreground">
                                "Contents stay hidden until you ask. Copy a whole note, or just the password on its line."
                            </dd>
                        </div>
                    </dl>
                </div>
                <div>
                    <h2 class="font-display text-3xl">"Before you rely on it"</h2>
                    <dl class="mt-6 divide-y divide-border">
                        <div class="py-4">
                            <dt class="font-medium">"A lost passkey can't be reset"</dt>
                            <dd class="mt-1 text-muted-foreground">
                                "Nobody else has it, so nobody can open the box for you. Keep a copy somewhere safe."
                            </dd>
                        </div>
                        <div class="py-4">
                            <dt class="font-medium">"Short passkeys can be guessed"</dt>
                            <dd class="mt-1 text-muted-foreground">
                                "Anyone who got hold of the stored text could try millions a second. Four or five random words hold up."
                            </dd>
                        </div>
                        <div class="py-4">
                            <dt class="font-medium">"Box names aren't encrypted"</dt>
                            <dd class="mt-1 text-muted-foreground">
                                "Only what's inside is. Name a box “Bank”, not your account number."
                            </dd>
                        </div>
                    </dl>
                </div>
            </div>
        </section>
    </main>
    <footer class="border-t border-border">
        <div
            class="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-8 sm:px-6"
        >
            <p class="text-sm text-muted-foreground">
                "Encrypted with AES-256 in your browser."
            </p>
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
