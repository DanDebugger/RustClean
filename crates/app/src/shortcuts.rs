//! Keyboard shortcuts. Presentation only: none of them can start a cleanup,
//! a restore, a purge or any other action that changes files or state. They
//! open the command palette, focus a search field and leave selection mode.
//!
//! App shortcuts are ignored while a dialog is open, a menu is open or a text
//! field has keyboard focus. Escape closes dialogs through egui's own modal
//! handling, so it is only claimed here when nothing else could use it.

use egui::{Context, Id, Key, KeyboardShortcut, Modifiers};

/// Cmd+K (Ctrl+K elsewhere): the command palette.
pub const PALETTE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::K);
/// Cmd+F (Ctrl+F elsewhere): the current page's search field.
pub const SEARCH: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);

/// What the user pressed this frame, when app shortcuts are allowed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pressed {
    pub palette: bool,
    pub search: bool,
}

/// True while a dialog or menu is open, or a text field has focus. App
/// shortcuts must not fire then. The modal layer is the previous frame's, so
/// a dialog opened this frame counts from the next one.
pub fn blocked(ctx: &Context) -> bool {
    ctx.memory(|m| m.top_modal_layer().is_some())
        || ctx.any_popup_open()
        || ctx.egui_wants_keyboard_input()
}

/// Consumes Cmd/Ctrl+K and Cmd/Ctrl+F, unless a dialog, menu or text field
/// is active (then nothing is consumed and nothing is reported).
pub fn poll(ctx: &Context) -> Pressed {
    if blocked(ctx) {
        return Pressed::default();
    }
    ctx.input_mut(|i| Pressed {
        palette: i.consume_shortcut(&PALETTE),
        search: i.consume_shortcut(&SEARCH),
    })
}

/// Escape for leaving selection mode: only when no dialog, menu or text
/// field wants it. Call it only when there is a selection mode to leave, so
/// that Escape stays free for everything else.
pub fn take_escape(ctx: &Context) -> bool {
    if blocked(ctx) {
        return false;
    }
    ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Escape))
}

fn search_flag() -> Id {
    Id::new("rustclean_focus_search")
}

/// Asks the page drawn this frame to focus its search field, if it has one.
pub fn request_search_focus(ctx: &Context) {
    ctx.data_mut(|d| d.insert_temp(search_flag(), true));
}

/// A search field calls this when it is drawn: true once per request.
pub fn take_search_focus(ctx: &Context) -> bool {
    ctx.data_mut(|d| d.remove_temp::<bool>(search_flag()))
        .unwrap_or(false)
}

/// Every page search field passes its response through here: it shows the
/// shortcut in its tooltip and takes focus when the user asked for it.
pub fn search_field(ctx: &Context, response: egui::Response) -> egui::Response {
    if take_search_focus(ctx) {
        response.request_focus();
    }
    response.on_hover_text(tip(ctx, "Search", SEARCH))
}

/// Pages without a search field leave the request unclaimed; it must not
/// carry over to a later frame or page.
pub fn clear_search_request(ctx: &Context) {
    ctx.data_mut(|d| d.remove_temp::<bool>(search_flag()));
}

/// The keys of a shortcut in the platform's own notation: "⌘K" on macOS,
/// "Ctrl+K" elsewhere. Only Cmd/Ctrl shortcuts exist here. The ⌘ is Phosphor's
/// command glyph: egui's default fonts have no ⌘ and would spell out "Cmd+".
pub fn keys(ctx: &Context, shortcut: &KeyboardShortcut) -> String {
    let key = shortcut.logical_key.name();
    if matches!(ctx.os(), egui::os::OperatingSystem::Mac) {
        format!("{}{key}", egui_phosphor::regular::COMMAND)
    } else {
        format!("Ctrl+{key}")
    }
}

/// "Search (⌘F)": the shortcut in the platform's own notation.
pub fn tip(ctx: &Context, text: &str, shortcut: KeyboardShortcut) -> String {
    format!("{text} ({})", keys(ctx, &shortcut))
}

/// Every shortcut for the Settings page: what it does, and the keys.
pub fn list(ctx: &Context) -> Vec<(&'static str, String)> {
    vec![
        ("Open the command palette", keys(ctx, &PALETTE)),
        ("Search the current page", keys(ctx, &SEARCH)),
        ("Close a dialog or the palette", "Esc".into()),
        (
            "Leave selection mode (your selection is kept)",
            "Esc".into(),
        ),
        (
            "Move to the next or previous item",
            "Tab / Shift+Tab".into(),
        ),
        ("Open or press the focused item", "Enter / Space".into()),
        ("Palette: choose a result", "↑ ↓ then Enter".into()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_use_the_platform_notation() {
        let ctx = Context::default();
        // Formatting needs the fonts, which exist once a frame has run.
        let _ = ctx.run_ui(Default::default(), |ui| {
            let ctx = ui.ctx();
            let label = keys(ctx, &PALETTE);
            assert!(label.ends_with('K'), "{label}");
            if cfg!(target_os = "macos") {
                assert!(
                    label.starts_with(egui_phosphor::regular::COMMAND),
                    "{label}"
                );
            } else {
                assert!(label.starts_with("Ctrl+"), "{label}");
            }
            assert_eq!(
                tip(ctx, "Search", SEARCH),
                format!("Search ({})", keys(ctx, &SEARCH))
            );
            assert!(
                list(ctx)
                    .iter()
                    .all(|(what, keys)| !what.is_empty() && !keys.is_empty())
            );
        });
    }

    #[test]
    fn a_search_request_is_taken_once_and_can_be_cleared() {
        let ctx = Context::default();
        assert!(!take_search_focus(&ctx));
        request_search_focus(&ctx);
        assert!(take_search_focus(&ctx));
        assert!(!take_search_focus(&ctx));
        request_search_focus(&ctx);
        clear_search_request(&ctx);
        assert!(!take_search_focus(&ctx));
    }
}
